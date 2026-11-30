// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {QuantumAlgorithmRegistry} from "./QuantumAlgorithmRegistry.sol";

/// @title SSTORE2
/// @notice Minimal SSTORE2 bytecode data store: prefixes raw bytes with STOP (0x00)
///         so the pointer contract can never execute arbitrary bytecode, and reads
///         via EXTCODECOPY (~0.09 gas/byte vs 65.6 gas/byte for cold SLOAD).
library SSTORE2 {
    error PayloadEmpty();
    error PayloadTooLarge(uint256 len);
    error DeployFailed();
    error InvalidPointer();

    /// @dev 24,576 - 1 byte STOP prefix = 24,575 max payload bytes (EIP-170 safe pre-fork).
    uint256 internal constant MAX_DATA_SIZE = 24_575;

    function write(bytes memory data) internal returns (address pointer) {
        if (data.length == 0) revert PayloadEmpty();
        if (data.length > MAX_DATA_SIZE) revert PayloadTooLarge(data.length);

        bytes memory runtime = abi.encodePacked(hex"00", data);
        uint256 len = runtime.length;
        // Minimal creation code (10 bytes):
        //   PUSH2 len | DUP1 | PUSH1 0x0a | RETURNDATASIZE (0) | CODECOPY | RETURNDATASIZE (0) | RETURN
        bytes memory initCode = abi.encodePacked(
            hex"61", uint16(len),
            hex"80",
            hex"600a",
            hex"3d",
            hex"39",
            hex"3d",
            hex"f3",
            runtime
        );
        assembly ("memory-safe") {
            pointer := create(0, add(initCode, 32), mload(initCode))
        }
        if (pointer == address(0)) revert DeployFailed();
    }

    function read(address pointer) internal view returns (bytes memory data) {
        uint256 codeSize;
        assembly ("memory-safe") {
            codeSize := extcodesize(pointer)
        }
        if (codeSize <= 1) revert InvalidPointer();
        uint256 size = codeSize - 1;
        assembly ("memory-safe") {
            data := mload(0x40)
            mstore(0x40, add(data, and(add(add(size, 0x20), 0x1f), not(0x1f))))
            mstore(data, size)
            extcodecopy(pointer, add(data, 0x20), 1, size)
        }
    }
}

/// @title HybridQuantumVault
/// @notice Hardened post-quantum smart account & treasury vault for Quai EVM (QIP-A).
///         Combines:
///           1. SSTORE2 runtime-bytecode public key storage (or 32-byte hash-only calldata mode)
///           2. Full 32-byte Keccak-256 public key commitment (128-bit PQ preimage security)
///           3. Hybrid ECDSA (low-S enforced) + NIST FIPS 204 ML-DSA or FIPS 205 SLH-DSA-128s primary auth
///           4. Optional dual-PQ AND-gate spending policy (primary PQ + hash-based SLH-DSA-128s co-signature
///              for all spends or above a configurable wei threshold / any contract call)
///           5. Stateless NIST FIPS 205 SLH-DSA-128s cold guardian with 3-day timelock + owner veto
///           6. One-way permanent classical ECDSA retirement preserving the live vault address
///           7. Strict CEI ordering and storage reentrancy lock
contract HybridQuantumVault {
    /// @dev Half of secp256k1 curve order N/2 (EIP-2 low-S malleability bound).
    uint256 private constant SECP256K1_HALF_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @dev Minimum recovery timelock enforced whenever a cold guardian is configured.
    uint64 public constant MIN_RECOVERY_DELAY = 3 days;

    bytes32 private constant EXEC_DOMAIN = keccak256("QUAI_HYBRID_QUANTUM_VAULT_EXEC_V1");
    bytes32 private constant EXEC_DUAL_PQ_DOMAIN = keccak256("QUAI_HYBRID_QUANTUM_VAULT_EXEC_DUAL_PQ_V1");
    bytes32 private constant DUAL_PQ_POLICY_DOMAIN = keccak256("QUAI_HYBRID_QUANTUM_VAULT_DUAL_PQ_POLICY_V1");
    bytes32 private constant ROTATE_DOMAIN = keccak256("QUAI_HYBRID_QUANTUM_VAULT_ROTATE_V1");
    bytes32 private constant CANCEL_DOMAIN = keccak256("QUAI_HYBRID_QUANTUM_VAULT_CANCEL_V1");
    bytes32 private constant GUARDIAN_DOMAIN = keccak256("QUAI_HYBRID_QUANTUM_VAULT_GUARDIAN_V1");
    bytes32 private constant RETIRE_CLASSICAL_DOMAIN = keccak256("QUAI_HYBRID_QUANTUM_VAULT_RETIRE_CLASSICAL_V1");

    enum KeyStorageMode {
        CalldataHashOnly,
        SSTORE2Code
    }

    struct PendingRecovery {
        uint8 newAlgId;
        bool active;
        uint64 unlockTime;
        bytes32 newPqPubKeyHash;
        address newEcOwner;
        bool newHybridMode;
    }

    QuantumAlgorithmRegistry public immutable registry;

    address public ecOwner;
    uint8   public pqAlgId;
    bytes32 public pqPubKeyHash;
    address public sstore2PubKeyPtr;
    bool    public hybridMode;
    /// @notice One-way latch: once true, classical ECDSA authority is permanently retired
    ///         and can never be re-enabled by rotation or guardian recovery.
    bool    public classicalRetired;

    /// @notice 32-byte SLH-DSA-128s public key (fits in 1 storage slot; hash-only cold backup & dual-PQ co-signer).
    bytes32 public slhGuardianPubKey;
    uint64  public recoveryDelay;
    PendingRecovery public pendingRecovery;

    /// @notice Opt-in dual-PQ spending policy: when true, any spend with
    ///         `value >= dualPqThresholdWei || data.length > 0` (or ALL spends when
    ///         `dualPqThresholdWei == 0`) requires BOTH the primary PQ key AND the
    ///         hash-based SLH-DSA-128s guardian key via `executeDualPQ*`.
    bool    public dualPqEnabled;
    uint256 public dualPqThresholdWei;

    uint256 public nonce;
    uint256 private _lock = 1;

    error ReentrantCall();
    error InvalidRegistry();
    error InvalidOwner();
    error InvalidAlgorithm(uint8 algId);
    error InvalidPubKeyLength(uint256 got, uint256 expected);
    error RecoveryDelayTooShort(uint64 got, uint64 minRequired);
    error BadPubKeyHash();
    error NoSSTORE2Pointer();
    error InvalidECDSASignature();
    error InvalidPQSignature();
    error InvalidGuardianPQSignature();
    error DualPQRequired();
    error CallFailed(bytes revertData);
    error NoGuardianConfigured();
    error RecoveryNotPending();
    error RecoveryTimelocked(uint64 nowTs, uint64 unlockTs);
    error ZeroTarget();
    error ClassicalAuthorityRetired();

    event ClassicalAuthorityPermanentlyRetired(uint256 indexed nonce);
    event DualPqPolicyUpdated(bool enabled, uint256 thresholdWei, uint256 indexed nonce);

    event Executed(
        address indexed to,
        uint256 value,
        uint256 indexed nonce,
        uint8 algId,
        bool hybrid
    );
    event ExecutedDualPQ(
        address indexed to,
        uint256 value,
        uint256 indexed nonce,
        uint8 primaryAlgId,
        bool hybrid
    );
    event KeysRotated(
        address indexed newEcOwner,
        uint8 indexed newAlgId,
        bytes32 newPqPubKeyHash,
        address newSstore2Ptr,
        bool newHybridMode
    );
    event RecoveryInitiated(
        uint8 indexed newAlgId,
        bytes32 newPqPubKeyHash,
        address newEcOwner,
        bool newHybridMode,
        uint64 unlockTime
    );
    event RecoveryCancelled(uint256 indexed nonce);
    event RecoveryFinalized(
        uint8 indexed newAlgId,
        bytes32 newPqPubKeyHash,
        address newEcOwner,
        address newSstore2Ptr,
        bool newHybridMode
    );

    modifier nonReentrant() {
        if (_lock != 1) revert ReentrantCall();
        _lock = 2;
        _;
        _lock = 1;
    }

    constructor(
        QuantumAlgorithmRegistry _registry,
        address _ecOwner,
        uint8 _pqAlgId,
        bytes memory _pqPubKey,
        KeyStorageMode _mode,
        bool _hybridMode,
        bytes32 _slhGuardianPubKey,
        uint64 _recoveryDelay
    ) payable {
        if (address(_registry) == address(0)) revert InvalidRegistry();
        if (_hybridMode && _ecOwner == address(0)) revert InvalidOwner();

        QuantumAlgorithmRegistry.AlgConfig memory cfg = _registry.getAlgorithm(_pqAlgId);
        if (!cfg.active) revert InvalidAlgorithm(_pqAlgId);
        if (_pqPubKey.length != cfg.pubkeyBytes) {
            revert InvalidPubKeyLength(_pqPubKey.length, cfg.pubkeyBytes);
        }
        if (_slhGuardianPubKey != bytes32(0) && _recoveryDelay < MIN_RECOVERY_DELAY) {
            revert RecoveryDelayTooShort(_recoveryDelay, MIN_RECOVERY_DELAY);
        }

        registry = _registry;
        ecOwner = _ecOwner;
        pqAlgId = _pqAlgId;
        pqPubKeyHash = keccak256(_pqPubKey);
        if (_mode == KeyStorageMode.SSTORE2Code) {
            sstore2PubKeyPtr = SSTORE2.write(_pqPubKey);
        }
        hybridMode = _hybridMode;
        slhGuardianPubKey = _slhGuardianPubKey;
        recoveryDelay = _recoveryDelay;
    }

    receive() external payable {}

    /// @notice Compute the canonical execution signing digest (32 bytes).
    function computeDigest(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 _nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(EXEC_DOMAIN, block.chainid, address(this), to, value, keccak256(data), _nonce)
        );
    }

    /// @notice Compute the domain-separated signing digest for dual-PQ (primary PQ + SLH-DSA-128s) execution.
    function computeDualPQDigest(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 _nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(EXEC_DUAL_PQ_DOMAIN, block.chainid, address(this), to, value, keccak256(data), _nonce)
        );
    }

    /// @notice Compute the domain-separated signing digest for updating the dual-PQ spending policy.
    function computeDualPqPolicyDigest(
        bool enabled,
        uint256 thresholdWei,
        uint256 _nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(DUAL_PQ_POLICY_DOMAIN, block.chainid, address(this), enabled, thresholdWei, _nonce)
        );
    }

    /// @notice Returns true if a spend of `(value, dataLength)` requires dual-PQ co-signing under current policy.
    function requiresDualPQ(uint256 value, uint256 dataLength) public view returns (bool) {
        if (!dualPqEnabled) return false;
        if (dualPqThresholdWei == 0) return true;
        return value >= dualPqThresholdWei || dataLength > 0;
    }

    /// @notice Compute the signing digest for guardian recovery initiation.
    function computeGuardianDigest(
        uint8 newAlgId,
        bytes32 newPqPubKeyHash,
        address newEcOwner,
        bool newHybridMode,
        uint256 _nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                GUARDIAN_DOMAIN,
                block.chainid,
                address(this),
                newAlgId,
                newPqPubKeyHash,
                newEcOwner,
                newHybridMode,
                _nonce
            )
        );
    }

    /// @notice Compute the signing digest for cancelling a pending guardian recovery.
    function computeCancelRecoveryDigest(uint256 _nonce) public view returns (bytes32) {
        return keccak256(abi.encode(CANCEL_DOMAIN, block.chainid, address(this), _nonce));
    }

    /// @notice Compute the signing digest for owner-initiated key rotation.
    function computeRotateKeysDigest(
        address newEcOwner,
        uint8 newAlgId,
        bytes32 newPqPubKeyHash,
        KeyStorageMode newMode,
        bool newHybridMode,
        uint256 _nonce
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                ROTATE_DOMAIN,
                block.chainid,
                address(this),
                newEcOwner,
                newAlgId,
                newPqPubKeyHash,
                uint8(newMode),
                newHybridMode,
                _nonce
            )
        );
    }

    /// @notice Compute the signing digest for permanently retiring classical ECDSA authority.
    function computeRetireClassicalDigest(uint256 _nonce) public view returns (bytes32) {
        return keccak256(abi.encode(RETIRE_CLASSICAL_DOMAIN, block.chainid, address(this), _nonce));
    }

    /// @notice Execute a vault transaction using SSTORE2-stored PQ public key (optimal QIP-A path).
    function executeSSTORE2PK(
        address to,
        uint256 value,
        bytes calldata data,
        bytes calldata pqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant returns (bytes memory res) {
        if (to == address(0)) revert ZeroTarget();
        if (requiresDualPQ(value, data.length)) revert DualPQRequired();
        address ptr = sstore2PubKeyPtr;
        if (ptr == address(0)) revert NoSSTORE2Pointer();

        bytes memory pk = SSTORE2.read(ptr);
        if (keccak256(pk) != pqPubKeyHash) revert BadPubKeyHash();

        uint256 curNonce = nonce;
        nonce = curNonce + 1;

        bytes32 digest = computeDigest(to, value, data, curNonce);
        _verifyOwnerAuthStored(digest, pk, pqSig, v, r, s);

        res = _dispatch(to, value, data);
        emit Executed(to, value, curNonce, pqAlgId, hybridMode);
    }

    /// @notice Execute a vault transaction passing the PQ public key in calldata (hash-verified).
    function executeCalldataPK(
        address to,
        uint256 value,
        bytes calldata data,
        bytes calldata pqPubKey,
        bytes calldata pqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant returns (bytes memory res) {
        if (to == address(0)) revert ZeroTarget();
        if (requiresDualPQ(value, data.length)) revert DualPQRequired();
        if (keccak256(pqPubKey) != pqPubKeyHash) revert BadPubKeyHash();

        uint256 curNonce = nonce;
        nonce = curNonce + 1;

        bytes32 digest = computeDigest(to, value, data, curNonce);
        if (hybridMode) _verifyECDSA(digest, v, r, s);
        if (!registry.verify(pqAlgId, digest, pqPubKey, pqSig)) revert InvalidPQSignature();

        res = _dispatch(to, value, data);
        emit Executed(to, value, curNonce, pqAlgId, hybridMode);
    }

    /// @notice Execute a vault transaction requiring BOTH the SSTORE2-stored primary PQ key
    ///         AND the hash-based SLH-DSA-128s guardian key (independent lattice + hash AND-gate).
    function executeDualPQSSTORE2PK(
        address to,
        uint256 value,
        bytes calldata data,
        bytes calldata primaryPqSig,
        bytes calldata slhGuardianSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant returns (bytes memory res) {
        if (to == address(0)) revert ZeroTarget();
        if (slhGuardianPubKey == bytes32(0)) revert NoGuardianConfigured();
        address ptr = sstore2PubKeyPtr;
        if (ptr == address(0)) revert NoSSTORE2Pointer();

        bytes memory pk = SSTORE2.read(ptr);
        if (keccak256(pk) != pqPubKeyHash) revert BadPubKeyHash();

        uint256 curNonce = nonce;
        nonce = curNonce + 1;

        bytes32 digest = computeDualPQDigest(to, value, data, curNonce);
        _verifyOwnerAuthStored(digest, pk, primaryPqSig, v, r, s);
        _verifyGuardianSlhDsa(digest, slhGuardianSig);

        res = _dispatch(to, value, data);
        emit ExecutedDualPQ(to, value, curNonce, pqAlgId, hybridMode);
    }

    /// @notice Execute a vault transaction in CalldataHashOnly mode requiring BOTH the primary
    ///         PQ key AND the hash-based SLH-DSA-128s guardian key.
    function executeDualPQCalldataPK(
        address to,
        uint256 value,
        bytes calldata data,
        bytes calldata primaryPqPubKey,
        bytes calldata primaryPqSig,
        bytes calldata slhGuardianSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant returns (bytes memory res) {
        if (to == address(0)) revert ZeroTarget();
        if (slhGuardianPubKey == bytes32(0)) revert NoGuardianConfigured();
        if (keccak256(primaryPqPubKey) != pqPubKeyHash) revert BadPubKeyHash();

        uint256 curNonce = nonce;
        nonce = curNonce + 1;

        bytes32 digest = computeDualPQDigest(to, value, data, curNonce);
        if (hybridMode) _verifyECDSA(digest, v, r, s);
        if (!registry.verify(pqAlgId, digest, primaryPqPubKey, primaryPqSig)) {
            revert InvalidPQSignature();
        }
        _verifyGuardianSlhDsa(digest, slhGuardianSig);

        res = _dispatch(to, value, data);
        emit ExecutedDualPQ(to, value, curNonce, pqAlgId, hybridMode);
    }

    /// @notice Enable, tune, or disable the dual-PQ spending policy (SSTORE2 key mode).
    ///         Always requires BOTH owner auth AND a live SLH-DSA-128s guardian signature so:
    ///         (1) enabling proves the guardian key is active & valid before locking funds, and
    ///         (2) a compromised primary lattice key can never disable or relax the threshold.
    function configureDualPqPolicy(
        bool enabled,
        uint256 thresholdWei,
        bytes calldata primaryPqSig,
        bytes calldata slhGuardianSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        address ptr = sstore2PubKeyPtr;
        if (ptr == address(0)) revert NoSSTORE2Pointer();
        bytes memory pk = SSTORE2.read(ptr);
        if (keccak256(pk) != pqPubKeyHash) revert BadPubKeyHash();
        _configureDualPqPolicyInternal(enabled, thresholdWei, pk, primaryPqSig, slhGuardianSig, v, r, s);
    }

    /// @notice Enable, tune, or disable the dual-PQ spending policy (CalldataHashOnly mode).
    function configureDualPqPolicyCalldataPK(
        bool enabled,
        uint256 thresholdWei,
        bytes calldata primaryPqPubKey,
        bytes calldata primaryPqSig,
        bytes calldata slhGuardianSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        if (keccak256(primaryPqPubKey) != pqPubKeyHash) revert BadPubKeyHash();
        _configureDualPqPolicyInternal(
            enabled, thresholdWei, primaryPqPubKey, primaryPqSig, slhGuardianSig, v, r, s
        );
    }

    /// @notice Owner-authorized key/algorithm rotation (SSTORE2 key mode; immediate, no 3-day timelock).
    function rotateOwnerKeys(
        address newEcOwner,
        uint8 newAlgId,
        bytes calldata newPqPubKey,
        KeyStorageMode newMode,
        bool newHybridMode,
        bytes calldata currentPqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        address ptr = sstore2PubKeyPtr;
        if (ptr == address(0)) revert NoSSTORE2Pointer();
        bytes memory currentPk = SSTORE2.read(ptr);
        if (keccak256(currentPk) != pqPubKeyHash) revert BadPubKeyHash();

        _rotateOwnerKeysInternal(
            newEcOwner, newAlgId, newPqPubKey, newMode, newHybridMode, currentPk, currentPqSig, v, r, s
        );
    }

    /// @notice Owner-authorized key/algorithm rotation for CalldataHashOnly vaults.
    function rotateOwnerKeysCalldataPK(
        address newEcOwner,
        uint8 newAlgId,
        bytes calldata newPqPubKey,
        KeyStorageMode newMode,
        bool newHybridMode,
        bytes calldata currentPqPubKey,
        bytes calldata currentPqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        if (keccak256(currentPqPubKey) != pqPubKeyHash) revert BadPubKeyHash();
        _rotateOwnerKeysInternal(
            newEcOwner, newAlgId, newPqPubKey, newMode, newHybridMode, currentPqPubKey, currentPqSig, v, r, s
        );
    }

    /// @notice Permanently and irreversibly retire classical ECDSA authority (SSTORE2 key mode),
    ///         preserving this vault's live address under PQ-only authorization.
    function retireClassicalAuthority(
        bytes calldata pqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        address ptr = sstore2PubKeyPtr;
        if (ptr == address(0)) revert NoSSTORE2Pointer();
        bytes memory pk = SSTORE2.read(ptr);
        if (keccak256(pk) != pqPubKeyHash) revert BadPubKeyHash();
        _retireClassicalInternal(pk, pqSig, v, r, s);
    }

    /// @notice Permanently and irreversibly retire classical ECDSA authority (CalldataHashOnly mode).
    function retireClassicalAuthorityCalldataPK(
        bytes calldata pqPubKey,
        bytes calldata pqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        if (keccak256(pqPubKey) != pqPubKeyHash) revert BadPubKeyHash();
        _retireClassicalInternal(pqPubKey, pqSig, v, r, s);
    }

    /// @notice Initiate emergency key rotation using the stateless SLH-DSA-128s cold guardian.
    ///         Enforces the 3-day timelock before finalization so an active owner can veto.
    function initiateGuardianRecovery(
        uint8 newAlgId,
        bytes32 newPqPubKeyHash,
        address newEcOwner,
        bool newHybridMode,
        bytes calldata slhSig
    ) external nonReentrant {
        if (slhGuardianPubKey == bytes32(0)) revert NoGuardianConfigured();
        if (classicalRetired && (newHybridMode || newEcOwner != address(0))) {
            revert ClassicalAuthorityRetired();
        }
        if (newHybridMode && newEcOwner == address(0)) revert InvalidOwner();
        if (!registry.isAlgorithmActive(newAlgId)) revert InvalidAlgorithm(newAlgId);
        if (newPqPubKeyHash == bytes32(0)) revert BadPubKeyHash();

        uint256 curNonce = nonce;
        nonce = curNonce + 1;

        bytes32 digest = computeGuardianDigest(
            newAlgId, newPqPubKeyHash, newEcOwner, newHybridMode, curNonce
        );
        bytes memory gpk = abi.encodePacked(slhGuardianPubKey);
        if (!registry.verifyStored(registry.ALG_SLHDSA_128S(), digest, gpk, slhSig)) {
            revert InvalidPQSignature();
        }

        uint64 unlockTime = uint64(block.timestamp) + recoveryDelay;
        pendingRecovery = PendingRecovery({
            newAlgId: newAlgId,
            active: true,
            unlockTime: unlockTime,
            newPqPubKeyHash: newPqPubKeyHash,
            newEcOwner: newEcOwner,
            newHybridMode: newHybridMode
        });
        emit RecoveryInitiated(newAlgId, newPqPubKeyHash, newEcOwner, newHybridMode, unlockTime);
    }

    /// @notice Cancel a pending guardian recovery during the 3-day timelock (SSTORE2 key mode).
    function cancelGuardianRecovery(
        bytes calldata pqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        address ptr = sstore2PubKeyPtr;
        if (ptr == address(0)) revert NoSSTORE2Pointer();
        bytes memory pk = SSTORE2.read(ptr);
        if (keccak256(pk) != pqPubKeyHash) revert BadPubKeyHash();
        _cancelRecoveryInternal(pk, pqSig, v, r, s);
    }

    /// @notice Cancel a pending guardian recovery during the 3-day timelock (CalldataHashOnly mode).
    function cancelGuardianRecoveryCalldataPK(
        bytes calldata pqPubKey,
        bytes calldata pqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant {
        if (keccak256(pqPubKey) != pqPubKeyHash) revert BadPubKeyHash();
        _cancelRecoveryInternal(pqPubKey, pqSig, v, r, s);
    }

    /// @notice Finalize a timelocked guardian recovery after `recoveryDelay` has elapsed.
    ///         If `newStoredPubKey` is provided, writes it into a fresh SSTORE2 pointer;
    ///         if empty, switches the vault to CalldataHashOnly mode.
    function finalizeGuardianRecovery(bytes calldata newStoredPubKey) external nonReentrant {
        PendingRecovery memory pr = pendingRecovery;
        if (!pr.active) revert RecoveryNotPending();
        if (uint64(block.timestamp) < pr.unlockTime) {
            revert RecoveryTimelocked(uint64(block.timestamp), pr.unlockTime);
        }
        if (classicalRetired && (pr.newHybridMode || pr.newEcOwner != address(0))) {
            revert ClassicalAuthorityRetired();
        }

        delete pendingRecovery;

        pqAlgId = pr.newAlgId;
        pqPubKeyHash = pr.newPqPubKeyHash;
        ecOwner = pr.newEcOwner;
        hybridMode = pr.newHybridMode;

        if (newStoredPubKey.length > 0) {
            QuantumAlgorithmRegistry.AlgConfig memory cfg = registry.getAlgorithm(pr.newAlgId);
            if (!cfg.active) revert InvalidAlgorithm(pr.newAlgId);
            if (newStoredPubKey.length != cfg.pubkeyBytes) {
                revert InvalidPubKeyLength(newStoredPubKey.length, cfg.pubkeyBytes);
            }
            if (keccak256(newStoredPubKey) != pr.newPqPubKeyHash) revert BadPubKeyHash();
            sstore2PubKeyPtr = SSTORE2.write(newStoredPubKey);
        } else {
            sstore2PubKeyPtr = address(0);
        }

        emit RecoveryFinalized(pqAlgId, pqPubKeyHash, ecOwner, sstore2PubKeyPtr, hybridMode);
    }

    function _rotateOwnerKeysInternal(
        address newEcOwner,
        uint8 newAlgId,
        bytes calldata newPqPubKey,
        KeyStorageMode newMode,
        bool newHybridMode,
        bytes memory currentPk,
        bytes calldata currentPqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal {
        // When dual-PQ protection is active, single-PQ owner rotation is blocked so a
        // compromised primary lattice key cannot swap out the owner key unilaterally.
        if (dualPqEnabled) revert DualPQRequired();
        if (classicalRetired && (newHybridMode || newEcOwner != address(0))) {
            revert ClassicalAuthorityRetired();
        }
        if (newHybridMode && newEcOwner == address(0)) revert InvalidOwner();
        QuantumAlgorithmRegistry.AlgConfig memory cfg = registry.getAlgorithm(newAlgId);
        if (!cfg.active) revert InvalidAlgorithm(newAlgId);
        if (newPqPubKey.length != cfg.pubkeyBytes) {
            revert InvalidPubKeyLength(newPqPubKey.length, cfg.pubkeyBytes);
        }

        uint256 curNonce = nonce;
        nonce = curNonce + 1;

        bytes32 newHash = keccak256(newPqPubKey);
        bytes32 digest = computeRotateKeysDigest(
            newEcOwner, newAlgId, newHash, newMode, newHybridMode, curNonce
        );
        _verifyOwnerAuthStored(digest, currentPk, currentPqSig, v, r, s);

        ecOwner = newEcOwner;
        pqAlgId = newAlgId;
        pqPubKeyHash = newHash;
        hybridMode = newHybridMode;
        if (newMode == KeyStorageMode.SSTORE2Code) {
            sstore2PubKeyPtr = SSTORE2.write(newPqPubKey);
        } else {
            sstore2PubKeyPtr = address(0);
        }
        delete pendingRecovery;
        emit KeysRotated(newEcOwner, newAlgId, newHash, sstore2PubKeyPtr, newHybridMode);
    }

    function _retireClassicalInternal(
        bytes memory pk,
        bytes calldata pqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal {
        if (classicalRetired) revert ClassicalAuthorityRetired();

        uint256 curNonce = nonce;
        nonce = curNonce + 1;

        bytes32 digest = computeRetireClassicalDigest(curNonce);
        _verifyOwnerAuthStored(digest, pk, pqSig, v, r, s);

        classicalRetired = true;
        hybridMode = false;
        ecOwner = address(0);
        delete pendingRecovery;
        emit ClassicalAuthorityPermanentlyRetired(curNonce);
    }

    function _cancelRecoveryInternal(
        bytes memory pk,
        bytes calldata pqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal {
        if (!pendingRecovery.active) revert RecoveryNotPending();

        uint256 curNonce = nonce;
        nonce = curNonce + 1;

        bytes32 digest = computeCancelRecoveryDigest(curNonce);
        _verifyOwnerAuthStored(digest, pk, pqSig, v, r, s);

        delete pendingRecovery;
        emit RecoveryCancelled(curNonce);
    }

    function _configureDualPqPolicyInternal(
        bool enabled,
        uint256 thresholdWei,
        bytes memory pk,
        bytes calldata primaryPqSig,
        bytes calldata slhGuardianSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal {
        if (slhGuardianPubKey == bytes32(0)) revert NoGuardianConfigured();

        uint256 curNonce = nonce;
        nonce = curNonce + 1;

        bytes32 digest = computeDualPqPolicyDigest(enabled, thresholdWei, curNonce);
        _verifyOwnerAuthStored(digest, pk, primaryPqSig, v, r, s);
        _verifyGuardianSlhDsa(digest, slhGuardianSig);

        dualPqEnabled = enabled;
        dualPqThresholdWei = enabled ? thresholdWei : 0;
        emit DualPqPolicyUpdated(dualPqEnabled, dualPqThresholdWei, curNonce);
    }

    function _verifyGuardianSlhDsa(bytes32 digest, bytes calldata slhSig) internal view {
        bytes memory gpk = abi.encodePacked(slhGuardianPubKey);
        if (!registry.verifyStored(registry.ALG_SLHDSA_128S(), digest, gpk, slhSig)) {
            revert InvalidGuardianPQSignature();
        }
    }

    function _verifyOwnerAuthStored(
        bytes32 digest,
        bytes memory pk,
        bytes calldata pqSig,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) internal view {
        if (hybridMode) _verifyECDSA(digest, v, r, s);
        if (!registry.verifyStored(pqAlgId, digest, pk, pqSig)) revert InvalidPQSignature();
    }

    function _verifyECDSA(bytes32 digest, uint8 v, bytes32 r, bytes32 s) internal view {
        if (v != 27 && v != 28) revert InvalidECDSASignature();
        if (uint256(s) == 0 || uint256(s) > SECP256K1_HALF_ORDER) revert InvalidECDSASignature();
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0) || recovered != ecOwner) revert InvalidECDSASignature();
    }

    function _dispatch(address to, uint256 value, bytes calldata data)
        internal
        returns (bytes memory res)
    {
        bool ok;
        (ok, res) = to.call{value: value}(data);
        if (!ok) revert CallFailed(res);
    }
}
