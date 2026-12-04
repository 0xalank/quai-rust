// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {QuantumAlgorithmRegistry} from "./QuantumAlgorithmRegistry.sol";
import {HybridQuantumVault} from "./HybridQuantumVault.sol";

/// @title VaultFactory
/// @notice Deterministic CREATE2 factory for deploying QIP-A HybridQuantumVault instances.
///         Supports counterfactual address computation so wallets and treasuries can grind
///         a Quai shard-local CREATE2 salt off-chain before funding or deploying.
contract VaultFactory {
    QuantumAlgorithmRegistry public immutable registry;
    uint256 public vaultCount;
    mapping(address => bool) public isVault;

    error InvalidRegistry();

    event VaultDeployed(
        address indexed vault,
        address indexed ecOwner,
        uint8 indexed pqAlgId,
        bytes32 pqPubKeyHash,
        bytes32 salt,
        HybridQuantumVault.KeyStorageMode mode,
        bool hybridMode
    );

    constructor(QuantumAlgorithmRegistry _registry) {
        if (address(_registry) == address(0)) revert InvalidRegistry();
        registry = _registry;
    }

    /// @notice Deterministically deploy a HybridQuantumVault via CREATE2.
    function deployVault(
        address ecOwner,
        uint8 pqAlgId,
        bytes calldata pqPubKey,
        HybridQuantumVault.KeyStorageMode mode,
        bool hybridMode,
        bytes32 slhGuardianPubKey,
        uint64 recoveryDelay,
        bytes32 salt
    ) external payable returns (HybridQuantumVault vault) {
        vault = new HybridQuantumVault{value: msg.value, salt: salt}(
            registry,
            ecOwner,
            pqAlgId,
            pqPubKey,
            mode,
            hybridMode,
            slhGuardianPubKey,
            recoveryDelay
        );
        isVault[address(vault)] = true;
        unchecked {
            vaultCount += 1;
        }
        emit VaultDeployed(
            address(vault),
            ecOwner,
            pqAlgId,
            keccak256(pqPubKey),
            salt,
            mode,
            hybridMode
        );
    }

    /// @notice Counterfactually compute the CREATE2 address of a vault before deployment.
    function computeVaultAddress(
        address ecOwner,
        uint8 pqAlgId,
        bytes calldata pqPubKey,
        HybridQuantumVault.KeyStorageMode mode,
        bool hybridMode,
        bytes32 slhGuardianPubKey,
        uint64 recoveryDelay,
        bytes32 salt
    ) external view returns (address predicted) {
        bytes memory initCode = abi.encodePacked(
            type(HybridQuantumVault).creationCode,
            abi.encode(
                registry,
                ecOwner,
                pqAlgId,
                pqPubKey,
                mode,
                hybridMode,
                slhGuardianPubKey,
                recoveryDelay
            )
        );
        bytes32 hash = keccak256(
            abi.encodePacked(bytes1(0xff), address(this), salt, keccak256(initCode))
        );
        predicted = address(uint160(uint256(hash)));
    }
}
