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
        _installMock(address(0x0103), 84,  32 + 2592 + 4627); // ML-DSA-87    (~24k gas, CNSA 2.0)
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
        _bench("SLH-DSA-128s [Calldata]", 3, 32, 7856, HybridQuantumVault.KeyStorageMode.CalldataHashOnly, true);
        _bench("SLH-DSA-128s [SSTORE2] ", 3, 32, 7856, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true);
        _bench("ML-DSA-87 [CalldataPK]", 4, 2592, 4627, HybridQuantumVault.KeyStorageMode.CalldataHashOnly, true);
        _bench("ML-DSA-87 [SSTORE2]   ", 4, 2592, 4627, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true);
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

        // ALG_MAYO_2 (5) is inactive by default in QIP-20 registry (revised Round-3: 2,928 B pk / 239 B sig)
        bytes memory mayoPk = _fakeBytes(2928, 5);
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
        // Governance MUST NOT be able to replace ML-DSA-44, ML-DSA-65, SLH-DSA-128s, or ML-DSA-87 verifiers
        vm.expectRevert(
            abi.encodeWithSelector(QuantumAlgorithmRegistry.AlgorithmAlreadyRegistered.selector, uint8(1))
        );
        registry.registerAlgorithm(1, address(0xDEAD), 1312, 2420);

        vm.expectRevert(
            abi.encodeWithSelector(QuantumAlgorithmRegistry.AlgorithmAlreadyRegistered.selector, uint8(3))
        );
        registry.registerAlgorithm(3, address(0xDEAD), 32, 7856);

        vm.expectRevert(
            abi.encodeWithSelector(QuantumAlgorithmRegistry.AlgorithmAlreadyRegistered.selector, uint8(4))
        );
        registry.registerAlgorithm(4, address(0xDEAD), 2592, 4627);

        // Governance CAN append a brand-new future slot once (e.g. slot 5 = revised Round-3 MAYO-2),
        // and then it becomes immutable too.
        registry.registerAlgorithm(5, address(0x0104), 2928, 239);
        require(registry.isAlgorithmActive(5), "newly registered slot 5 must be active");

        vm.expectRevert(
            abi.encodeWithSelector(QuantumAlgorithmRegistry.AlgorithmAlreadyRegistered.selector, uint8(5))
        );
        registry.registerAlgorithm(5, address(0xBEEF), 2928, 239);
    }

    function test_MLDSA87_CNSA20_HybridAndPQOnlySpend() public {
        bytes memory pk = _fakeBytes(2592, 87);
        bytes memory validSig = _fakeBytes(4627, 88);
        bytes memory forgedSig = _fakeBytes(4627, 88);
        forgedSig[forgedSig.length - 1] = 0xFF;

        HybridQuantumVault vault = new HybridQuantumVault{value: 5 ether}(
            registry, ecOwner, 4, pk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, SLH_GUARDIAN_PK, 3 days
        );
        require(vault.pqAlgId() == 4 && vault.sstore2PubKeyPtr() != address(0), "ML-DSA-87 SSTORE2 setup failed");

        bytes32 d0 = vault.computeDigest(address(recipient), 1 ether, "", 0);
        (uint8 v0, bytes32 r0, bytes32 s0) = vm.sign(ecPriv, d0);

        vm.expectRevert(HybridQuantumVault.InvalidPQSignature.selector);
        vault.executeSSTORE2PK(address(recipient), 1 ether, "", forgedSig, v0, r0, s0);

        uint256 beforeBal = recipient.received();
        vault.executeSSTORE2PK(address(recipient), 1 ether, "", validSig, v0, r0, s0);
        require(recipient.received() == beforeBal + 1 ether && vault.nonce() == 1, "ML-DSA-87 hybrid spend failed");

        bytes32 retDigest = vault.computeRetireClassicalDigest(vault.nonce());
        (uint8 vr, bytes32 rr, bytes32 sr) = vm.sign(ecPriv, retDigest);
        vault.retireClassicalAuthority(validSig, vr, rr, sr);
        require(vault.classicalRetired() && !vault.hybridMode(), "ML-DSA-87 classical retirement failed");

        vault.executeSSTORE2PK(address(recipient), 1 ether, "", validSig, 0, bytes32(0), bytes32(0));
        require(recipient.received() == beforeBal + 2 ether && vault.nonce() == 3, "ML-DSA-87 PQ-only spend failed");
    }

    function test_MAYO2_Round3_GasProfile() public {
        // Revised NIST Round-3 MAYO-2 (2,928 B pk, 239 B sig) registered append-only at slot 5 (0x0104)
        registry.registerAlgorithm(5, address(0x0104), 2928, 239);
        _installMock(address(0x0104), 40, 32 + 2928 + 239); // ~12k calibrated verify gas baseline
        _bench("MAYO-2 R3 [CalldataPK]", 5, 2928, 239, HybridQuantumVault.KeyStorageMode.CalldataHashOnly, true);
        _bench("MAYO-2 R3 [SSTORE2]   ", 5, 2928, 239, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true);
        _bench("MAYO-2 R3 [SSTORE2 PQ]", 5, 2928, 239, HybridQuantumVault.KeyStorageMode.SSTORE2Code, false);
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

    function test_PrimarySLHDSA128s_HashOnlyTreasurySpendAndRetirement() public {
        // Primary ALG_SLHDSA_128S (32 B pk, 7,856 B sig) in CalldataHashOnly mode: zero lattice dependence.
        bytes memory slhPrimaryPk = _fakeBytes(32, 91);
        bytes memory slhSigValid = _fakeBytes(7856, 92);
        bytes memory slhSigForged = _fakeBytes(7856, 92);
        slhSigForged[slhSigForged.length - 1] = 0xFF;

        uint256 gDeploy0 = gasleft();
        HybridQuantumVault vault = new HybridQuantumVault{value: 5 ether}(
            registry,
            ecOwner,
            3, // ALG_SLHDSA_128S
            slhPrimaryPk,
            HybridQuantumVault.KeyStorageMode.CalldataHashOnly,
            true,
            SLH_GUARDIAN_PK,
            3 days
        );
        uint256 deployGas = gDeploy0 - gasleft();
        require(vault.pqAlgId() == 3 && vault.sstore2PubKeyPtr() == address(0), "primary SLH-DSA setup failed");

        // 1. Forged SLH-DSA-128s primary sig reverts even with valid ECDSA
        bytes32 d0 = vault.computeDigest(address(recipient), 1 ether, "", 0);
        (uint8 v0, bytes32 r0, bytes32 s0) = vm.sign(ecPriv, d0);
        vm.expectRevert(HybridQuantumVault.InvalidPQSignature.selector);
        vault.executeCalldataPK(address(recipient), 1 ether, "", slhPrimaryPk, slhSigForged, v0, r0, s0);

        // 2. Valid Hybrid (ECDSA + SLH-DSA-128s) treasury spend succeeds
        uint256 beforeBal = recipient.received();
        bytes memory cdHybrid = abi.encodeCall(
            vault.executeCalldataPK,
            (address(recipient), 1 ether, "", slhPrimaryPk, slhSigValid, v0, r0, s0)
        );
        uint256 gExec0 = gasleft();
        vault.executeCalldataPK(address(recipient), 1 ether, "", slhPrimaryPk, slhSigValid, v0, r0, s0);
        uint256 execGasHybrid = gExec0 - gasleft();
        require(recipient.received() == beforeBal + 1 ether && vault.nonce() == 1, "hybrid SLH-DSA spend failed");
        emit BenchGas(
            "SLH-DSA-128s Primary Hybrid",
            deployGas,
            execGasHybrid,
            cdHybrid.length,
            _calldataGas(cdHybrid),
            21000 + _calldataGas(cdHybrid) + execGasHybrid
        );

        // 3. Permanently retire classical ECDSA authority -> pure hash-only SLH-DSA-128s treasury
        bytes32 retDigest = vault.computeRetireClassicalDigest(vault.nonce());
        (uint8 vr, bytes32 rr, bytes32 sr) = vm.sign(ecPriv, retDigest);
        vault.retireClassicalAuthorityCalldataPK(slhPrimaryPk, slhSigValid, vr, rr, sr);
        require(vault.classicalRetired() && !vault.hybridMode() && vault.ecOwner() == address(0), "retire failed");

        // 4. Pure hash-only PQ spend (zero ECDSA: v=0, r=0, s=0)
        bytes memory cdPqOnly = abi.encodeCall(
            vault.executeCalldataPK,
            (address(recipient), 1 ether, "", slhPrimaryPk, slhSigValid, 0, bytes32(0), bytes32(0))
        );
        uint256 gExec1 = gasleft();
        vault.executeCalldataPK(address(recipient), 1 ether, "", slhPrimaryPk, slhSigValid, 0, bytes32(0), bytes32(0));
        uint256 execGasPqOnly = gExec1 - gasleft();
        require(recipient.received() == beforeBal + 2 ether && vault.nonce() == 3, "PQ-only SLH-DSA spend failed");
        emit BenchGas(
            "SLH-DSA-128s Primary PQ-Only",
            deployGas,
            execGasPqOnly,
            cdPqOnly.length,
            _calldataGas(cdPqOnly),
            21000 + _calldataGas(cdPqOnly) + execGasPqOnly
        );
    }

    function test_DualPQ_ThresholdAndGateEnforcement() public {
        bytes memory pk = _fakeBytes(1312, 1);
        HybridQuantumVault vault = new HybridQuantumVault{value: 10 ether}(
            registry, ecOwner, 1, pk, HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, SLH_GUARDIAN_PK, 3 days
        );

        bytes memory mldsaSig = _fakeBytes(2420, 41);
        bytes memory badMldsaSig = _fakeBytes(2420, 41);
        badMldsaSig[badMldsaSig.length - 1] = 0xFF;

        bytes memory slhSig = _fakeBytes(7856, 42);
        bytes memory badSlhSig = _fakeBytes(7856, 42);
        badSlhSig[badSlhSig.length - 1] = 0xFF;

        // 1. Policy configuration requires live SLH-DSA-128s guardian co-signature (forged guardian sig reverts)
        bytes32 polDigest0 = vault.computeDualPqPolicyDigest(true, 1 ether, 0);
        (uint8 vp0, bytes32 rp0, bytes32 sp0) = vm.sign(ecPriv, polDigest0);
        vm.expectRevert(HybridQuantumVault.InvalidGuardianPQSignature.selector);
        vault.configureDualPqPolicy(true, 1 ether, mldsaSig, badSlhSig, vp0, rp0, sp0);

        // Enable dual-PQ policy with 1 ETH threshold
        vault.configureDualPqPolicy(true, 1 ether, mldsaSig, slhSig, vp0, rp0, sp0);
        require(vault.dualPqEnabled() && vault.dualPqThresholdWei() == 1 ether, "dual-PQ policy not set");
        require(!vault.requiresDualPQ(0.5 ether, 0), "below-threshold plain transfer should be single-PQ");
        require(vault.requiresDualPQ(1 ether, 0), "at-threshold transfer must require dual-PQ");
        require(vault.requiresDualPQ(0, 4), "arbitrary contract call must require dual-PQ");

        // 2. Small transfer (< 1 ETH, empty data) succeeds with single-PQ ML-DSA-44
        uint256 beforeBal = recipient.received();
        bytes32 dSmall = vault.computeDigest(address(recipient), 0.5 ether, "", vault.nonce());
        (uint8 vs, bytes32 rs, bytes32 ss) = vm.sign(ecPriv, dSmall);
        vault.executeSSTORE2PK(address(recipient), 0.5 ether, "", mldsaSig, vs, rs, ss);
        require(recipient.received() == beforeBal + 0.5 ether, "small hot transfer failed");

        // 3. Large transfer (>= 1 ETH) via single-PQ reverts with DualPQRequired
        vm.expectRevert(HybridQuantumVault.DualPQRequired.selector);
        vault.executeSSTORE2PK(address(recipient), 1 ether, "", mldsaSig, vs, rs, ss);

        // 4. Zero-value calldata transfer (e.g. ERC-20 transfer bypass attempt) reverts with DualPQRequired
        vm.expectRevert(HybridQuantumVault.DualPQRequired.selector);
        vault.executeSSTORE2PK(address(recipient), 0, hex"a9059cbb", mldsaSig, vs, rs, ss);

        // 5. Unilateral single-PQ key rotation reverts with DualPQRequired while dual-PQ is enabled
        vm.expectRevert(HybridQuantumVault.DualPQRequired.selector);
        vault.rotateOwnerKeys(
            ecOwner, 2, _fakeBytes(1952, 2), HybridQuantumVault.KeyStorageMode.SSTORE2Code, true, mldsaSig, vs, rs, ss
        );

        // 6. Dual-PQ spend rejects forged SLH-DSA-128s or forged ML-DSA-44 independently
        bytes32 dDual = vault.computeDualPQDigest(address(recipient), 2 ether, "", vault.nonce());
        (uint8 vd, bytes32 rd, bytes32 sd) = vm.sign(ecPriv, dDual);

        vm.expectRevert(HybridQuantumVault.InvalidGuardianPQSignature.selector);
        vault.executeDualPQSSTORE2PK(address(recipient), 2 ether, "", mldsaSig, badSlhSig, vd, rd, sd);

        vm.expectRevert(HybridQuantumVault.InvalidPQSignature.selector);
        vault.executeDualPQSSTORE2PK(address(recipient), 2 ether, "", badMldsaSig, slhSig, vd, rd, sd);

        // 7. Valid dual-PQ (ECDSA + ML-DSA-44 + SLH-DSA-128s) spend succeeds
        bytes memory cdDual = abi.encodeCall(
            vault.executeDualPQSSTORE2PK,
            (address(recipient), 2 ether, "", mldsaSig, slhSig, vd, rd, sd)
        );
        uint256 gDual0 = gasleft();
        vault.executeDualPQSSTORE2PK(address(recipient), 2 ether, "", mldsaSig, slhSig, vd, rd, sd);
        uint256 execGasDual = gDual0 - gasleft();
        require(recipient.received() == beforeBal + 2.5 ether, "dual-PQ spend balance mismatch");
        emit BenchGas(
            "Dual-PQ (ML-DSA-44+SLH-DSA) SSTORE2",
            0,
            execGasDual,
            cdDual.length,
            _calldataGas(cdDual),
            21000 + _calldataGas(cdDual) + execGasDual
        );

        // 8. Retire classical authority and verify pure dual-PQ (zero ECDSA) + threshold=0 all-spend gate
        bytes32 retD = vault.computeRetireClassicalDigest(vault.nonce());
        (uint8 vret, bytes32 rret, bytes32 sret) = vm.sign(ecPriv, retD);
        vault.retireClassicalAuthority(mldsaSig, vret, rret, sret);

        // Tighten threshold to 0 (ALL spends require dual-PQ) under pure dual-PQ auth (zero ECDSA)
        vault.configureDualPqPolicy(true, 0, mldsaSig, slhSig, 0, bytes32(0), bytes32(0));
        require(vault.requiresDualPQ(1 wei, 0), "threshold=0 must require dual-PQ for every spend");

        vm.expectRevert(HybridQuantumVault.DualPQRequired.selector);
        vault.executeSSTORE2PK(address(recipient), 0.1 ether, "", mldsaSig, 0, bytes32(0), bytes32(0));

        vault.executeDualPQSSTORE2PK(address(recipient), 1 ether, "", mldsaSig, slhSig, 0, bytes32(0), bytes32(0));
        require(recipient.received() == beforeBal + 3.5 ether, "post-retirement dual-PQ spend failed");
    }

    function test_DualPQ_CalldataPKParity() public {
        bytes memory pk = _fakeBytes(1312, 1);
        HybridQuantumVault vault = new HybridQuantumVault{value: 5 ether}(
            registry, ecOwner, 1, pk, HybridQuantumVault.KeyStorageMode.CalldataHashOnly, true, SLH_GUARDIAN_PK, 3 days
        );
        bytes memory mldsaSig = _fakeBytes(2420, 51);
        bytes memory slhSig = _fakeBytes(7856, 52);

        bytes32 polDigest = vault.computeDualPqPolicyDigest(true, 0, 0);
        (uint8 vp, bytes32 rp, bytes32 sp) = vm.sign(ecPriv, polDigest);
        vault.configureDualPqPolicyCalldataPK(true, 0, pk, mldsaSig, slhSig, vp, rp, sp);
        require(vault.dualPqEnabled() && vault.dualPqThresholdWei() == 0, "CalldataPK dual-PQ policy failed");

        vm.expectRevert(HybridQuantumVault.DualPQRequired.selector);
        vault.executeCalldataPK(address(recipient), 0.1 ether, "", pk, mldsaSig, vp, rp, sp);

        uint256 beforeBal = recipient.received();
        bytes32 dDual = vault.computeDualPQDigest(address(recipient), 1 ether, "", vault.nonce());
        (uint8 vd, bytes32 rd, bytes32 sd) = vm.sign(ecPriv, dDual);
        vault.executeDualPQCalldataPK(address(recipient), 1 ether, "", pk, mldsaSig, slhSig, vd, rd, sd);
        require(recipient.received() == beforeBal + 1 ether, "CalldataPK dual-PQ spend failed");
    }
}
