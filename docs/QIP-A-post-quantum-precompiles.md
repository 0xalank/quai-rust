# QIP-A: Post-Quantum Signature Verification Precompiles & Hybrid Quantum Vaults

| Field | Value |
| :--- | :--- |
| **QIP** | QIP-A |
| **Title** | Post-Quantum Signature Verification Precompiles (`ML-DSA-44`, `ML-DSA-65`, `SLH-DSA-128s`) and `SSTORE2` Hybrid Quantum Vaults |
| **Status** | Draft / Implemented on `--network local` |
| **Type** | Standards Track — Core (EVM Precompiles) |
| **Created** | 2026-11-28 |
| **Requires** | None (strictly additive, fork-gated; 100% `colosseum` mainnet parity prior to activation) |

---

## 1. Abstract

QIP-A introduces three pure-cryptography, 100% stateless NIST-standardized post-quantum signature verification precompiles into the Quai EVM:

- **`0x0100` — `VERIFY_MLDSA44`** (NIST FIPS 204 `ML-DSA-44`, fixed cost **12,000 gas**)
- **`0x0101` — `VERIFY_MLDSA65`** (NIST FIPS 204 `ML-DSA-65`, fixed cost **18,000 gas**)
- **`0x0102` — `VERIFY_SLHDSA128S`** (NIST FIPS 205 `SLH-DSA-SHAKE-128s`, fixed cost **85,000 gas**)

Alongside these precompiles, QIP-A specifies a canonical smart-contract custody kit (`QuantumAlgorithmRegistry`, `SSTORE2`-backed `HybridQuantumVault` with full 32-byte Keccak-256 public-key commitments and a 3-day timelocked `SLH-DSA-128s` cold guardian, and deterministic `CREATE2` `VaultFactory`). Together, they enable immediate institutional and user post-quantum custody on Quai EVM with zero consensus-layer PoEM rewrite and full cross-client determinism between `quai-rust` and `go-quai`.

---

## 2. Motivation

Quai Network's Proof-of-Entropy-Minima (PoEM) merged proof-of-work consensus (`KawPoW`, `SHA-256d`, `Scrypt`, `Blake3`) is hash-only and has no continuously exposed elliptic-curve validator committees. However, user accounts on Quai EVM rely on `secp256k1` ECDSA (`ecrecover`), which is broken by Shor's algorithm on a Cryptographically Relevant Quantum Computer (CRQC):

1. **Permanent Public-Key Exposure:** Any Quai EVM externally owned account (EOA) that has ever broadcast a transaction has permanently exposed its `secp256k1` public key on-chain.
2. **151-Bit Address Truncation Ceiling:** Standard 20-byte Quai addresses reserve 9 bits for shard routing and ledger selection (`byte[0]` = `(region << 4) | zone`, `byte[1] & 0x80` = ledger bit), leaving 151 bits of hash entropy. Committing to a full **32-byte Keccak-256 hash** of the PQ public key inside a Quantum Vault restores full 128-bit quantum preimage resistance (`2^128` Grover bound) and ~`2^85` generic quantum collision resistance (BHT/CNS `2^(n/3)` bound).
3. **Crypto-Agility, Defense-in-Depth & Permanent Classical Retirement:** Requiring **Hybrid (`ECDSA + ML-DSA`)** authorization guarantees security is never weaker than classical `secp256k1` while a **stateless hash-only `SLH-DSA-128s` cold guardian** (32-byte public key fitting in 1 EVM storage slot) eliminates lattice monoculture risk. Furthermore, `HybridQuantumVault` exposes a one-way `retireClassicalAuthority()` latch (modeled on Algorand's permanent rekeying rather than revocable EIP-7702 delegation) so an existing vault preserves its live address while permanently zeroing `ecOwner` and blocking classical ECDSA from ever being re-enabled.
4. **100% Stateless Cryptography:** Neither QIP-A nor Quai's Qi roadmap uses stateful hash signatures (such as WOTS+, XMSS, or SHRINCS), eliminating key-reuse footguns across wallets, hardware backups, and static mining payout addresses.
5. **EVM Gas Efficiency via `SSTORE2`:** Naive Solidity storage (`bytes public`) incurs ~82,000+ cold `SLOAD` gas per spend for a 1,312-byte `ML-DSA-44` public key. Storing the public key once as `STOP`-prefixed runtime bytecode (`SSTORE2`) and loading it via `EXTCODECOPY` cuts deploy gas by ~30–50% and cuts execution gas to ~120k total L1 gas per hybrid spend (~31% cheaper than passing the public key in calldata).

---

## 3. Specification

### 3.1 Fork Activation & Mainnet Preservation

Activation is controlled **exclusively** by the chain schedule (`ForkSchedule.pq_precompiles` in `quai-rust`, `ChainConfig.PQPrecompilesBlock` in `go-quai`, zone block height):

- On `colosseum` (mainnet) and existing testnets (`garden`, `orchard`, `lighthouse`), `pq_precompiles = u64::MAX` / `nil` (disabled). Before activation, calls to `0x0100..=0x0102` execute as ordinary empty accounts with zero behavioral change to historical replay, gas accounting, or access lists.
- On `--network local` / private devnets, activation is configured strictly via the chain schedule (e.g., `0` or an explicit private activation height). No compile-time Cargo feature or build flag may override the chain schedule.

### 3.2 Precompile Addresses & Quai Shard Translation

| Precompile | Canonical Address | Zone-Local Address (`loc = [r, z]`) | Standard | Fixed Gas |
| :--- | :--- | :--- | :--- | ---: |
| `VERIFY_MLDSA44` | `0x0000000000000000000000000000000000000100` | `0x<rz>000000000000000000000000000000000100` | NIST FIPS 204 (`ML-DSA-44`) | `12,000` |
| `VERIFY_MLDSA65` | `0x0000000000000000000000000000000000000101` | `0x<rz>000000000000000000000000000000000101` | NIST FIPS 204 (`ML-DSA-65`) | `18,000` |
| `VERIFY_SLHDSA128S` | `0x0000000000000000000000000000000000000102` | `0x<rz>000000000000000000000000000000000102` | NIST FIPS 205 (`SLH-DSA-SHAKE-128s`) | `85,000` |

**Quai Shard Translation Rule:** Consistent with `go-quai`'s `EVM.precompile` (`core/vm/evm.go:55-68`) and `StateDB.PrepareAccessList`:
1. Any 20-byte address `a` satisfying `a[1..18] == [0; 17]`, `a[18] == 0x01`, and `a[19] <= 0x02` translates to the active zone's prefix `a[0] = (region << 4) | zone` when `pq_precompiles` is active.
2. Note that `a[1] == 0x00`, preserving Quai's ledger bit (`bit 7 == 0` for Quai EVM, never colliding with Qi ledger addresses where `a[1] & 0x80 != 0`).
3. Both the canonical `0x00..010N` and zone-prefixed `<prefix>..010N` forms are pre-warmed in `PrepareAccessList` (6 addresses added to the warm set when active) and excluded from `quai_createAccessList` traces.

### 3.3 Input/Output ABI & Cryptographic Semantics

All three precompiles follow an EIP-8051-compatible tightly packed input layout (`msg32 || pk || sig`) and pure-mode NIST verification with an **empty context string (`ctx = ""`)**:

| Precompile | `msg` (B) | `pk` (B) | `sig` (B) | Exact Input Length (B) | Verification Call |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `0x0100 VERIFY_MLDSA44` | 32 | 1,312 | 2,420 | **3,764** | FIPS 204 `ML-DSA.Verify(pk, msg, sig, ctx="")` |
| `0x0101 VERIFY_MLDSA65` | 32 | 1,952 | 3,309 | **5,293** | FIPS 204 `ML-DSA.Verify(pk, msg, sig, ctx="")` |
| `0x0102 VERIFY_SLHDSA128S` | 32 | 32 | 7,856 | **7,920** | FIPS 205 `slh_verify(msg, sig, ctx="", pk)` (`SLH-DSA-SHAKE-128s`) |

**Execution & Return Rules:**
1. **Gas Check First:** If `supplied_gas < required_gas`, execution halts immediately with `OutOfGas`, consuming all supplied gas and returning empty output.
2. **Fixed Gas Charge:** Otherwise, exactly `required_gas` is deducted regardless of input length or verification outcome.
3. **Output Encoding (32 bytes, big-endian boolean word):**
   - If `input.len() == exact_input_len`, `pk` decodes cleanly, and cryptographic verification succeeds -> returns `0x0000...0001` (32 bytes).
   - If `input.len() != exact_input_len`, `pk` or `sig` fails canonical decoding, or verification fails -> returns `0x0000...0000` (32 bytes) **without reverting**.

### 3.4 Gas Schedule Calibration

Empirical single-core median verification latency on reference Apple M1 Pro hardware (`darwin/arm64`) against `ECRECOVER` (`0x01`, 3,000 gas):

| Precompile | Pure Rust (`fips204`/`slh-dsa`) | Pure Go (`circl` / `dcrec`) | Ratio vs. Go `ecrecover` | Recommended Fixed Gas |
| :--- | ---: | ---: | ---: | ---: |
| `0x01 ECRECOVER` | 72.5 µs | 177.8 µs | 1.00× | `3,000` |
| `0x0100 VERIFY_MLDSA44` | 73.8 µs | 76.1 µs | 0.43× | **`12,000`** |
| `0x0101 VERIFY_MLDSA65` | 117.6 µs | 133.5 µs | 0.75× | **`18,000`** |
| `0x0102 VERIFY_SLHDSA128S` | 714.4 µs | 1,085.4 µs | 6.10× | **`85,000`** |

The fixed gas constants (`12,000 / 18,000 / 85,000`) incorporate a conservative DoS safety factor (~4–9× headroom over raw CPU time relative to CGO `secp256k1`) so a 50M-gas block filled purely with PQ precompile calls stays safely inside PoEM's 200 ms verification budget on commodity nodes.

---

## 4. Reference Smart Contracts (`contracts/quantum-vault/`)

QIP-A ships a hardened Solidity reference kit compiled with `solc 0.8.26`, `evm_version = "paris"` (compatible both pre- and post-`MaxCodeSizeForkHeight`), `optimizer_runs = 200`, `--via-ir`:

1. **`QuantumAlgorithmRegistry.sol`**: Maps core algorithm IDs (`1 = ML-DSA-44`, `2 = ML-DSA-65`, `3 = SLH-DSA-128s`) to QIP-A precompiles with strict byte-length enforcement. **Custody Trust Model**: all registered entries (including core slots `1..=3` and the `SLH-DSA-128s` guardian verifier) are **permanently immutable once registered**; governance is strictly append-only (`registerAlgorithm` for new future IDs `4+` only, plus optional permanent governance renunciation) and can never overwrite, redirect, or disable an existing verifier.
2. **`HybridQuantumVault.sol`**:
   - Stores PQ public keys in `STOP`-prefixed `SSTORE2` runtime bytecode (`EXTCODECOPY`), or supports `CalldataHashOnly` mode, always verified against the vault's 32-byte `pqPubKeyHash`.
   - Provides full feature parity across both `SSTORE2Code` and `CalldataHashOnly` modes for spending (`executeSSTORE2PK` / `executeCalldataPK`), owner key rotation (`rotateOwnerKeys` / `rotateOwnerKeysCalldataPK`), guardian veto (`cancelGuardianRecovery` / `cancelGuardianRecoveryCalldataPK`), and one-way permanent classical authority retirement (`retireClassicalAuthority` / `retireClassicalAuthorityCalldataPK`).
   - Enforces EIP-2 low-S (`s <= secp256k1.N / 2`, `v in {27, 28}`) ECDSA verification + PQ signature verification over a domain-separated digest (`EXEC_DOMAIN`, `block.chainid`, `address(this)`, `to`, `value`, `keccak256(data)`, `nonce`). Once `classicalRetired` is latched, `ecOwner` is zeroed and neither rotation nor guardian recovery can re-enable classical ECDSA.
   - Enforces Checks-Effects-Interactions (nonce incremented prior to external call) and a storage reentrancy lock.
   - Supports an optional 32-byte `SLH-DSA-128s` cold guardian with a mandatory minimum **3-day (`259,200 s`) timelock**, owner cancellation veto (`cancelGuardianRecovery`), and owner-authorized live key rotation (`rotateOwnerKeys`).
3. **`VaultFactory.sol`**: Deterministic `CREATE2` deployment + counterfactual address prediction (`computeVaultAddress`) enabling off-chain Quai shard-prefix salt grinding.

---

## 5. Cross-Client Test Vectors

Deterministic cross-client test vectors are stored in `fixtures/protocol/pq_precompiles.json` (27 vectors: 9 per precompile covering `valid`, `valid_exact_gas`, `invalid_sig`, `invalid_msg`, `invalid_pk`, `bad_len_short`, `bad_len_long`, `bad_len_empty`, and `oog`). Both the pure-Rust `quai-execution` implementation (`fips204` + `slh-dsa`) and the pure-Go prototype (`cloudflare/circl` matching `go-quai`'s runtime class) execute every vector to identical gas and 32-byte outputs.

---

## 6. Security Considerations

- **No State Mutation / Reentrancy:** All QIP-A precompiles are pure deterministic functions safe for `STATICCALL`.
- **No Signature Malleability on Hybrid Path:** `HybridQuantumVault` rejects high-S ECDSA signatures (`s > N/2`) and non-standard `v`, while NIST FIPS 204/205 signatures are non-malleable by construction.
- **Guardian Compromise Mitigation:** Because `initiateGuardianRecovery` enforces at least 3 days before `finalizeGuardianRecovery`, an active vault owner holding `(ecOwner, pqKey)` can cancel an unauthorized guardian recovery via `cancelGuardianRecovery` or rotate keys immediately via `rotateOwnerKeys`.
- **Zero Mainnet Consensus Risk:** All precompiles are gated behind `ForkSchedule.pq_precompiles` (`u64::MAX` on `colosseum`), preserving 100% consensus and RPC parity with `go-quai v0.57.0`.

---

## 7. Backwards Compatibility

QIP-A is strictly backwards-compatible with all existing Quai transactions, smart contracts, and RPC methods prior to the fork height. Existing EOAs continue operating unchanged and may migrate funds into `HybridQuantumVault` contracts immediately upon activation without protocol flag days.
