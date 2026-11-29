// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title QuantumAlgorithmRegistry
/// @notice EIP-7932-style post-quantum signature algorithm registry for Quai EVM (QIP-A).
///         Maps standardized algorithm IDs to native QIP-A precompile addresses so
///         Quantum Vaults and smart accounts gain crypto-agility without redeployment.
/// @dev    At QIP-A activation, NIST-finalized stateless schemes are enabled:
///           - ALG_MLDSA_44    (1) -> 0x0100 (1,312 B pk, 2,420 B sig, 12,000 gas)
///           - ALG_MLDSA_65    (2) -> 0x0101 (1,952 B pk, 3,309 B sig, 18,000 gas)
///           - ALG_SLHDSA_128S (3) -> 0x0102 (   32 B pk, 7,856 B sig, 85,000 gas)
///         Future NIST Round 3 / QIP-B+ slots (FN-DSA-512, MAYO-2, SQIsign-L1) are
///         reserved and inactive until a governance/protocol upgrade activates them.
contract QuantumAlgorithmRegistry {
    uint8 public constant ALG_MLDSA_44    = 1; // NIST FIPS 204 Level 2
    uint8 public constant ALG_MLDSA_65    = 2; // NIST FIPS 204 Level 3
    uint8 public constant ALG_SLHDSA_128S = 3; // NIST FIPS 205 Hash-only Cold Guardian
    uint8 public constant ALG_FNDSA_512   = 4; // Reserved (NIST FIPS 206 Draft)
    uint8 public constant ALG_MAYO_2      = 5; // Reserved (NIST Round 3)
    uint8 public constant ALG_SQISIGN_L1  = 6; // Reserved (NIST Round 3)

    struct AlgConfig {
        address precompile;
        uint16 pubkeyBytes;
        uint16 sigBytes;
        bool active;
    }

    error Unauthorized();
    error InvalidConfig();
    error InactiveAlgorithm(uint8 algId);
    error InvalidPubKeyLength(uint256 got, uint256 expected);
    error InvalidSigLength(uint256 got, uint256 expected);

    event AlgorithmConfigured(
        uint8 indexed algId,
        address indexed precompile,
        uint16 pubkeyBytes,
        uint16 sigBytes,
        bool active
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
        _setAlgorithm(ALG_MLDSA_44,    address(0x0100), 1312, 2420, true);
        _setAlgorithm(ALG_MLDSA_65,    address(0x0101), 1952, 3309, true);
        _setAlgorithm(ALG_SLHDSA_128S, address(0x0102),   32, 7856, true);
        // Reserved slots: inactive by default until future QIP activation.
        _setAlgorithm(ALG_FNDSA_512,   address(0x0103),  897,  666, false);
        _setAlgorithm(ALG_MAYO_2,      address(0x0104), 4368,  216, false);
        _setAlgorithm(ALG_SQISIGN_L1,  address(0x0105),   83,  200, false);
    }

    /// @notice Configure or toggle a PQ verification precompile slot (governance-gated).
    function setAlgorithm(
        uint8 algId,
        address precompile,
        uint16 pubkeyBytes,
        uint16 sigBytes,
        bool active
    ) external onlyGovernance {
        if (algId == 0 || precompile == address(0) || pubkeyBytes == 0 || sigBytes == 0) {
            revert InvalidConfig();
        }
        _setAlgorithm(algId, precompile, pubkeyBytes, sigBytes, active);
    }

    /// @notice Transfer governance authority (or renounce by setting to address(0) once immutable).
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

    function _setAlgorithm(
        uint8 algId,
        address precompile,
        uint16 pubkeyBytes,
        uint16 sigBytes,
        bool active
    ) internal {
        algorithms[algId] = AlgConfig(precompile, pubkeyBytes, sigBytes, active);
        emit AlgorithmConfigured(algId, precompile, pubkeyBytes, sigBytes, active);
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
