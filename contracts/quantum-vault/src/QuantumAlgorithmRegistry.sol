// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title QuantumAlgorithmRegistry
/// @notice EIP-7932-style post-quantum signature algorithm registry for Quai EVM (QIP-20).
///         Maps standardized algorithm IDs to native QIP-20 precompile addresses so
///         Quantum Vaults and smart accounts gain crypto-agility without redeployment.
/// @dev    Custody trust model:
///           - Core QIP-20 precompile bindings (1..=4: ML-DSA-44, ML-DSA-65, SLH-DSA-128s,
///             ML-DSA-87 CNSA 2.0) are written once in the constructor and are PERMANENTLY IMMUTABLE.
///           - Governance is strictly append-only (`registerAlgorithm`): it may register
///             new future algorithm IDs (5+) once their L1 precompile activates, and may
///             renounce governance (`transferGovernance(address(0))`), but can NEVER
///             overwrite, redirect, or disable any already-registered verifier (neither
///             owner spending verifiers nor the SLH-DSA-128s cold guardian verifier).
contract QuantumAlgorithmRegistry {
    uint8 public constant ALG_MLDSA_44    = 1; // NIST FIPS 204 Level 2
    uint8 public constant ALG_MLDSA_65    = 2; // NIST FIPS 204 Level 3
    uint8 public constant ALG_SLHDSA_128S = 3; // NIST FIPS 205 Hash-only Cold Guardian & Primary
    uint8 public constant ALG_MLDSA_87    = 4; // NIST FIPS 204 Level 5 (CNSA 2.0)
    uint8 public constant ALG_MAYO_2      = 5; // Reserved (NIST Round 3 — revised 2928 B / 239 B)
    uint8 public constant ALG_SQISIGN_L1  = 6; // Reserved (NIST Round 3)
    uint8 public constant ALG_FNDSA_512   = 7; // Reserved (NIST FIPS 206 Draft)

    struct AlgConfig {
        address precompile;
        uint16 pubkeyBytes;
        uint16 sigBytes;
        bool active;
    }

    error Unauthorized();
    error InvalidConfig();
    error AlgorithmAlreadyRegistered(uint8 algId);
    error InactiveAlgorithm(uint8 algId);
    error InvalidPubKeyLength(uint256 got, uint256 expected);
    error InvalidSigLength(uint256 got, uint256 expected);

    event AlgorithmRegistered(
        uint8 indexed algId,
        address indexed precompile,
        uint16 pubkeyBytes,
        uint16 sigBytes
    );
    event GovernanceTransferred(address indexed previousGovernance, address indexed newGovernance);

    address public governance;
    mapping(uint8 => AlgConfig) public algorithms;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor() {
        governance = msg.sender;
        _registerAlgorithm(ALG_MLDSA_44,    address(0x0100), 1312, 2420);
        _registerAlgorithm(ALG_MLDSA_65,    address(0x0101), 1952, 3309);
        _registerAlgorithm(ALG_SLHDSA_128S, address(0x0102),   32, 7856);
        _registerAlgorithm(ALG_MLDSA_87,    address(0x0103), 2592, 4627);
    }

    /// @notice Append-only registration of a NEW future PQ verification precompile slot.
    ///         Reverts if `algId` is already registered; existing verifiers are immutable.
    function registerAlgorithm(
        uint8 algId,
        address precompile,
        uint16 pubkeyBytes,
        uint16 sigBytes
    ) external onlyGovernance {
        if (algId == 0 || precompile == address(0) || pubkeyBytes == 0 || sigBytes == 0) {
            revert InvalidConfig();
        }
        if (algorithms[algId].precompile != address(0)) {
            revert AlgorithmAlreadyRegistered(algId);
        }
        _registerAlgorithm(algId, precompile, pubkeyBytes, sigBytes);
    }

    /// @notice Transfer governance authority (or permanently renounce by setting to address(0)).
    function transferGovernance(address newGovernance) external onlyGovernance {
        emit GovernanceTransferred(governance, newGovernance);
        governance = newGovernance;
    }

    function isAlgorithmActive(uint8 algId) external view returns (bool) {
        return algorithms[algId].active;
    }

    function getAlgorithm(uint8 algId) external view returns (AlgConfig memory) {
        return algorithms[algId];
    }

    /// @notice Verifies a PQ signature via the registered QIP-A precompile
    ///         (EIP-8051 ABI: msg32 || pk || sig).
    function verify(
        uint8 algId,
        bytes32 digest,
        bytes calldata pubKey,
        bytes calldata sig
    ) external view returns (bool) {
        AlgConfig memory cfg = algorithms[algId];
        if (!cfg.active) revert InactiveAlgorithm(algId);
        if (pubKey.length != cfg.pubkeyBytes) revert InvalidPubKeyLength(pubKey.length, cfg.pubkeyBytes);
        if (sig.length != cfg.sigBytes) revert InvalidSigLength(sig.length, cfg.sigBytes);

        bytes memory payload = abi.encodePacked(digest, pubKey, sig);
        return _staticcallPrecompile(cfg.precompile, payload);
    }

    /// @notice Memory variant used when a vault reads its public key from SSTORE2 bytecode.
    function verifyStored(
        uint8 algId,
        bytes32 digest,
        bytes memory pubKey,
        bytes calldata sig
    ) external view returns (bool) {
        AlgConfig memory cfg = algorithms[algId];
        if (!cfg.active) revert InactiveAlgorithm(algId);
        if (pubKey.length != cfg.pubkeyBytes) revert InvalidPubKeyLength(pubKey.length, cfg.pubkeyBytes);
        if (sig.length != cfg.sigBytes) revert InvalidSigLength(sig.length, cfg.sigBytes);

        bytes memory payload = abi.encodePacked(digest, pubKey, sig);
        return _staticcallPrecompile(cfg.precompile, payload);
    }

    function _registerAlgorithm(
        uint8 algId,
        address precompile,
        uint16 pubkeyBytes,
        uint16 sigBytes
    ) internal {
        algorithms[algId] = AlgConfig(precompile, pubkeyBytes, sigBytes, true);
        emit AlgorithmRegistered(algId, precompile, pubkeyBytes, sigBytes);
    }

    function _staticcallPrecompile(address precompile, bytes memory payload)
        internal
        view
        returns (bool)
    {
        (bool ok, bytes memory ret) = precompile.staticcall(payload);
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }
}
