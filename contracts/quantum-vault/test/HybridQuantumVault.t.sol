// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {QuantumAlgorithmRegistry} from "../src/QuantumAlgorithmRegistry.sol";
import {HybridQuantumVault} from "../src/HybridQuantumVault.sol";
import {VaultFactory} from "../src/VaultFactory.sol";

interface Vm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function warp(uint256 newTimestamp) external;
    function deal(address account, uint256 newBalance) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
}

/// @notice Calibrated precompile mock for Foundry unit tests: checks input length and
///         rejects any signature whose first byte is 0xFF (to test invalid-PQ-sig reverts).
contract CalibratedPrecompileMock {
    uint256 public immutable burnIterations;
    uint256 public immutable expectedLen;

    constructor(uint256 _burnIterations, uint256 _expectedLen) {
        burnIterations = _burnIterations;
        expectedLen = _expectedLen;
    }

    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length != expectedLen) {
            return abi.encode(uint256(0));
        }
        uint256 acc = uint256(keccak256(input[:64]));
        uint256 iters = burnIterations;
        for (uint256 i = 0; i < iters; ) {
            acc = uint256(keccak256(abi.encode(acc, i)));
            unchecked { ++i; }
        }
        if (acc == type(uint256).max) revert();
        // Sentinel: last byte 0xFF simulates an invalid PQ signature returning 0.
        if (input[input.length - 1] == 0xFF) {
            return abi.encode(uint256(0));
        }
        return abi.encode(uint256(1));
    }
}

contract DummyRecipient {
    uint256 public received;
    receive() external payable {
        received += msg.value;
    }
}

contract ReentrantAttacker {
    HybridQuantumVault public target;
    bool public attempted;
    bool public succeeded;

    constructor(HybridQuantumVault _target) {
        target = _target;
    }

    receive() external payable {
        if (!attempted) {
            attempted = true;
            (bool ok, ) = address(target).call(
                abi.encodeWithSelector(
                    target.executeSSTORE2PK.selector,
                    address(this),
                    0,
                    "",
                    hex"01",
                    uint8(27),
                    bytes32(0),
                    bytes32(0)
                )
            );
            succeeded = ok;
        }
    }
}

contract HybridQuantumVaultTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SECP256K1_N =
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    event BenchGas(
        string scenario,
        uint256 deployGas,
        uint256 execGas,
        uint256 calldataBytes,
        uint256 calldataGas,
        uint256 totalTxGas
    );

    QuantumAlgorithmRegistry registry;
    VaultFactory factory;
    DummyRecipient recipient;
    uint256 ecPriv = 0xA11CE;
    address ecOwner;
    bytes32 constant SLH_GUARDIAN_PK = keccak256("slh-dsa-128s-cold-treasury-guardian");

    function setUp() public {
        ecOwner = vm.addr(ecPriv);
        registry = new QuantumAlgorithmRegistry();
        factory = new VaultFactory(registry);
        recipient = new DummyRecipient();

        _installMock(address(0x0100), 40,  32 + 1312 + 2420); // ML-DSA-44    (~12k gas)
        _installMock(address(0x0101), 62,  32 + 1952 + 3309); // ML-DSA-65    (~18k gas)
        _installMock(address(0x0102), 320, 32 +   32 + 7856); // SLH-DSA-128s (~85k gas)
    }

    function _installMock(address precompile, uint256 iters, uint256 expectedLen) internal {
        CalibratedPrecompileMock m = new CalibratedPrecompileMock(iters, expectedLen);
        vm.etch(precompile, address(m).code);
    }

    function _fakeBytes(uint256 len, uint8 seed) internal pure returns (bytes memory b) {
        b = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            b[i] = bytes1(uint8(((i + seed) % 254) + 1)); // never 0xFF
        }
    }

    function _calldataGas(bytes memory payload) internal pure returns (uint256 g) {
        for (uint256 i = 0; i < payload.length; i++) {
            g += (payload[i] == 0) ? 4 : 16;
        }
    }

    function _bench(
        string memory label,
        uint8 algId,
        uint256 pkLen,
        uint256 sigLen,
        HybridQuantumVault.KeyStorageMode mode,
        bool hybrid
    ) internal {
        bytes memory pk = _fakeBytes(pkLen, algId);
        bytes memory sig = _fakeBytes(sigLen, algId + 77);

        uint256 g0 = gasleft();
        HybridQuantumVault vault = new HybridQuantumVault(
            registry, ecOwner, algId, pk, mode, hybrid, SLH_GUARDIAN_PK, 3 days
        );
        uint256 deployGas = g0 - gasleft();
        vm.deal(address(vault), 10 ether);

        uint256 beforeBal = recipient.received();
        bytes32 digest = vault.computeDigest(address(recipient), 1 ether, "", 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ecPriv, digest);

        bytes memory txCalldata;
        uint256 g1;
        uint256 execGas;
        if (mode == HybridQuantumVault.KeyStorageMode.CalldataHashOnly) {
            txCalldata = abi.encodeCall(vault.executeCalldataPK, (address(recipient), 1 ether, "", pk, sig, v, r, s));
            g1 = gasleft();
            vault.executeCalldataPK(address(recipient), 1 ether, "", pk, sig, v, r, s);
            execGas = g1 - gasleft();
        } else {
            txCalldata = abi.encodeCall(vault.executeSSTORE2PK, (address(recipient), 1 ether, "", sig, v, r, s));
            g1 = gasleft();
            vault.executeSSTORE2PK(address(recipient), 1 ether, "", sig, v, r, s);
            execGas = g1 - gasleft();
        }

        require(recipient.received() == beforeBal + 1 ether, "transfer mismatch");
        require(vault.nonce() == 1, "nonce mismatch");

        uint256 cdGas = _calldataGas(txCalldata);
        emit BenchGas(label, deployGas, execGas, txCalldata.length, cdGas, 21000 + cdGas + execGas);
    }

    function test_QIPA_VaultScenarios() public {
        _bench("ML-DSA-44 [CalldataPK]", 1, 1312, 2420, HybridQuantumVault.KeyStorageMode.CalldataHashOnly, true);
        _bench("ML-DSA-44 [SSTORE2]   ", 1, 1312, 2420, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true);
        _bench("ML-DSA-65 [SSTORE2]   ", 2, 1952, 3309, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true);
    }

    function test_VaultFactory_DeterministicCREATE2() public {
        bytes memory pk = _fakeBytes(1312, 1);
        bytes32 salt = keccak256("quai-vault-salt-0");
        address predicted = factory.computeVaultAddress(
            ecOwner, 1, pk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, SLH_GUARDIAN_PK, 3 days, salt
        );
        HybridQuantumVault deployed = factory.deployVault{value: 2 ether}(
            ecOwner, 1, pk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, SLH_GUARDIAN_PK, 3 days, salt
        );
        require(address(deployed) == predicted, "CREATE2 prediction mismatch");
        require(factory.isVault(address(deployed)), "factory missing vault");
        require(factory.vaultCount() == 1, "vault count mismatch");
        require(address(deployed).balance == 2 ether, "initial funding mismatch");
    }

    function test_SLHDSA128s_GuardianTimelockRecoveryAndCancel() public {
        bytes memory pk = _fakeBytes(1312, 1);
        HybridQuantumVault vault = new HybridQuantumVault(
            registry, ecOwner, 1, pk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, SLH_GUARDIAN_PK, 3 days
        );
        bytes memory newPk = _fakeBytes(1952, 2);
        bytes32 newHash = keccak256(newPk);
        bytes memory slhSig = _fakeBytes(7856, 33);

        // 1. Initiate guardian recovery -> timelocked for 3 days
        uint64 startTs = uint64(block.timestamp);
        uint64 unlockTs = startTs + 3 days;
        uint64 warpedTs = startTs + 2 days;
        vault.initiateGuardianRecovery(2, newHash, address(0), false, slhSig);
        vm.warp(warpedTs);
        vm.expectRevert(
            abi.encodeWithSelector(
                HybridQuantumVault.RecoveryTimelocked.selector,
                warpedTs,
                unlockTs
            )
        );
        vault.finalizeGuardianRecovery(newPk);

        // 2. Owner vetoes recovery during timelock
        bytes32 cancelDigest = vault.computeCancelRecoveryDigest(vault.nonce());
        (uint8 cv, bytes32 cr, bytes32 cs) = vm.sign(ecPriv, cancelDigest);
        vault.cancelGuardianRecovery(_fakeBytes(2420, 7), cv, cr, cs);

        vm.warp(block.timestamp + 2 days);
        vm.expectRevert(HybridQuantumVault.RecoveryNotPending.selector);
        vault.finalizeGuardianRecovery(newPk);

        // 3. Re-initiate and finalize after full 3-day delay
        uint256 g0 = gasleft();
        vault.initiateGuardianRecovery(2, newHash, address(0), false, slhSig);
        uint256 initGas = g0 - gasleft();
        vm.warp(block.timestamp + 3 days);
        uint256 g1 = gasleft();
        vault.finalizeGuardianRecovery(newPk);
        uint256 finGas = g1 - gasleft();

        emit BenchGas("SLH-DSA-128s Guardian Recovery", finGas, initGas, slhSig.length, _calldataGas(slhSig), 21000 + _calldataGas(slhSig) + initGas);
        require(vault.pqAlgId() == 2 && vault.pqPubKeyHash() == newHash && !vault.hybridMode(), "recovery state mismatch");
        require(vault.sstore2PubKeyPtr() != address(0), "new SSTORE2 ptr missing");
    }

    function test_RejectsBadSignaturesReplayMalleabilityAndReentrancy() public {
        bytes memory pk = _fakeBytes(1312, 1);
        HybridQuantumVault vault = new HybridQuantumVault(
            registry, ecOwner, 1, pk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, SLH_GUARDIAN_PK, 3 days
        );
        vm.deal(address(vault), 5 ether);

        bytes32 digest = vault.computeDigest(address(recipient), 1 ether, "", 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ecPriv, digest);
        bytes memory validSig = _fakeBytes(2420, 11);

        // High-S malleable ECDSA signature must revert
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flippedV = (v == 27) ? 28 : 27;
        vm.expectRevert(HybridQuantumVault.InvalidECDSASignature.selector);
        vault.executeSSTORE2PK(address(recipient), 1 ether, "", validSig, flippedV, r, highS);

        // Invalid PQ signature (0xFF sentinel) must revert
        bytes memory badPqSig = _fakeBytes(2420, 11);
        badPqSig[badPqSig.length - 1] = 0xFF;
        vm.expectRevert(HybridQuantumVault.InvalidPQSignature.selector);
        vault.executeSSTORE2PK(address(recipient), 1 ether, "", badPqSig, v, r, s);

        // Valid execution succeeds once, replay fails on nonce change
        vault.executeSSTORE2PK(address(recipient), 1 ether, "", validSig, v, r, s);
        vm.expectRevert(HybridQuantumVault.InvalidECDSASignature.selector);
        vault.executeSSTORE2PK(address(recipient), 1 ether, "", validSig, v, r, s);

        // Reentrancy attempt fails cleanly inside attacker's receive()
        ReentrantAttacker attacker = new ReentrantAttacker(vault);
        bytes32 d2 = vault.computeDigest(address(attacker), 1 ether, "", 1);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(ecPriv, d2);
        vault.executeSSTORE2PK(address(attacker), 1 ether, "", validSig, v2, r2, s2);
        require(attacker.attempted() && !attacker.succeeded(), "reentrancy guard failed");
    }

    function test_RejectsShortRecoveryDelayAndInactiveAlgorithms() public {
        bytes memory pk = _fakeBytes(1312, 1);
        vm.expectRevert(
            abi.encodeWithSelector(HybridQuantumVault.RecoveryDelayTooShort.selector, uint64(1 days), uint64(3 days))
        );
        new HybridQuantumVault(
            registry, ecOwner, 1, pk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, SLH_GUARDIAN_PK, 1 days
        );

        // ALG_MAYO_2 (5) is inactive by default in QIP-A registry
        bytes memory mayoPk = _fakeBytes(4368, 5);
        vm.expectRevert(abi.encodeWithSelector(HybridQuantumVault.InvalidAlgorithm.selector, uint8(5)));
        new HybridQuantumVault(
            registry, ecOwner, 5, mayoPk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, SLH_GUARDIAN_PK, 3 days
        );
    }

    function test_OwnerKeyRotation() public {
        bytes memory pk = _fakeBytes(1312, 1);
        HybridQuantumVault vault = new HybridQuantumVault(
            registry, ecOwner, 1, pk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, SLH_GUARDIAN_PK, 3 days
        );
        bytes memory newPk = _fakeBytes(1952, 2);
        bytes32 newHash = keccak256(newPk);
        bytes32 rotDigest = vault.computeRotateKeysDigest(
            ecOwner, 2, newHash, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, 0
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ecPriv, rotDigest);
        vault.rotateOwnerKeys(
            ecOwner, 2, newPk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, _fakeBytes(2420, 9), v, r, s
        );
        require(vault.pqAlgId() == 2 && vault.pqPubKeyHash() == newHash, "rotation failed");
    }

    function test_RegistryIsAppendOnlyAndImmutableForExistingVerifiers() public {
        // Governance MUST NOT be able to replace ML-DSA-44, ML-DSA-65, or SLH-DSA-128s guardian verifiers
        vm.expectRevert(
            abi.encodeWithSelector(QuantumAlgorithmRegistry.AlgorithmAlreadyRegistered.selector, uint8(1))
        );
        registry.registerAlgorithm(1, address(0xDEAD), 1312, 2420);

        vm.expectRevert(
            abi.encodeWithSelector(QuantumAlgorithmRegistry.AlgorithmAlreadyRegistered.selector, uint8(3))
        );
        registry.registerAlgorithm(3, address(0xDEAD), 32, 7856);

        // Governance CAN append a brand-new future slot once, and then it becomes immutable too
        registry.registerAlgorithm(4, address(0x0103), 897, 666);
        require(registry.isAlgorithmActive(4), "newly registered slot must be active");

        vm.expectRevert(
            abi.encodeWithSelector(QuantumAlgorithmRegistry.AlgorithmAlreadyRegistered.selector, uint8(4))
        );
        registry.registerAlgorithm(4, address(0xBEEF), 897, 666);
    }

    function test_CalldataPKVaultSupportsRotationAndGuardianVeto() public {
        bytes memory pk = _fakeBytes(1312, 1);
        HybridQuantumVault vault = new HybridQuantumVault(
            registry, ecOwner, 1, pk, HybridQuantumVault.KeyStorageMode.CalldataHashOnly, true, SLH_GUARDIAN_PK, 3 days
        );
        require(vault.sstore2PubKeyPtr() == address(0), "expected CalldataHashOnly mode");

        // 1. Guardian initiates recovery; CalldataPK owner CAN cancel it
        bytes memory newPk = _fakeBytes(1952, 2);
        bytes32 newHash = keccak256(newPk);
        vault.initiateGuardianRecovery(2, newHash, address(0), false, _fakeBytes(7856, 33));

        bytes32 cancelDigest = vault.computeCancelRecoveryDigest(vault.nonce());
        (uint8 cv, bytes32 cr, bytes32 cs) = vm.sign(ecPriv, cancelDigest);
        vault.cancelGuardianRecoveryCalldataPK(pk, _fakeBytes(2420, 7), cv, cr, cs);

        vm.warp(block.timestamp + 4 days);
        vm.expectRevert(HybridQuantumVault.RecoveryNotPending.selector);
        vault.finalizeGuardianRecovery(newPk);

        // 2. CalldataPK owner CAN rotate keys and migrate into SSTORE2Code
        bytes32 rotDigest = vault.computeRotateKeysDigest(
            ecOwner, 2, newHash, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, vault.nonce()
        );
        (uint8 rv, bytes32 rr, bytes32 rs) = vm.sign(ecPriv, rotDigest);
        vault.rotateOwnerKeysCalldataPK(
            ecOwner, 2, newPk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, pk, _fakeBytes(2420, 9), rv, rr, rs
        );
        require(vault.pqAlgId() == 2 && vault.sstore2PubKeyPtr() != address(0), "CalldataPK rotation failed");
    }

    function test_PermanentClassicalAuthorityRetirement() public {
        bytes memory pk = _fakeBytes(1312, 1);
        HybridQuantumVault vault = new HybridQuantumVault{value: 5 ether}(
            registry, ecOwner, 1, pk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, SLH_GUARDIAN_PK, 3 days
        );

        // 1. Permanently retire classical ECDSA authority while preserving live vault address
        bytes32 retDigest = vault.computeRetireClassicalDigest(vault.nonce());
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ecPriv, retDigest);
        vault.retireClassicalAuthority(_fakeBytes(2420, 11), v, r, s);
        require(vault.classicalRetired(), "classicalRetired latch not set");
        require(!vault.hybridMode(), "hybridMode must be false");
        require(vault.ecOwner() == address(0), "ecOwner must be zeroed");

        // 2. Re-enabling hybrid ECDSA via rotation or guardian recovery is permanently blocked
        bytes memory newPk = _fakeBytes(1952, 2);
        vm.expectRevert(HybridQuantumVault.ClassicalAuthorityRetired.selector);
        vault.rotateOwnerKeys(
            ecOwner, 2, newPk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, _fakeBytes(2420, 12), 0, bytes32(0), bytes32(0)
        );
        vm.expectRevert(HybridQuantumVault.ClassicalAuthorityRetired.selector);
        vault.initiateGuardianRecovery(2, keccak256(newPk), ecOwner, true, _fakeBytes(7856, 33));

        // 3. Vault continues spending purely under PQ ML-DSA-44 with zero ECDSA signature (v=0,r=0,s=0)
        uint256 beforeBal = recipient.received();
        vault.executeSSTORE2PK(address(recipient), 1 ether, "", _fakeBytes(2420, 13), 0, bytes32(0), bytes32(0));
        require(recipient.received() == beforeBal + 1 ether, "PQ-only post-retirement spend failed");
    }
}
