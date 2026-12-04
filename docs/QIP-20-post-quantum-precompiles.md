# QIP-20: Post-Quantum Signature Verification Precompiles & Hybrid Quantum Vaults

| Field | Value |
| :--- | :--- |
| **QIP** | QIP-20 *(formal draft in `qips/qip-0020.md`; formerly working alias QIP-A)* |
| **Title** | Post-Quantum Signature Verification Precompiles (`ML-DSA-44`, `ML-DSA-65`, `SLH-DSA-128s`, `ML-DSA-87`) and Hardened Hybrid / Dual-PQ Quantum Vaults |
| **Status** | Draft / Verified Two-Client Parity & Networked Execution Parity (`quai-rust` ↔ `go-quai`) |
| **Type** | Standards Track — Core (EVM Precompiles) |
| **Created** | 2026-11-28 *(numbered QIP-20 on 2026-12-02)* |
| **Requires** | None (strictly additive, fork-gated; 100% `colosseum` mainnet parity prior to activation) |

---

## 1. Abstract

QIP-20 introduces four pure-cryptography, 100% stateless NIST-standardized post-quantum signature verification precompiles into the Quai EVM:

- **`0x0100` — `VERIFY_MLDSA44`** (NIST FIPS 204 `ML-DSA-44`, fixed cost **12,000 gas**)
- **`0x0101` — `VERIFY_MLDSA65`** (NIST FIPS 204 `ML-DSA-65`, fixed cost **18,000 gas**)
- **`0x0102` — `VERIFY_SLHDSA128S`** (NIST FIPS 205 `SLH-DSA-SHAKE-128s`, fixed cost **85,000 gas**)
- **`0x0103` — `VERIFY_MLDSA87`** (NIST FIPS 204 `ML-DSA-87`, CNSA 2.0 Level 5, fixed cost **24,000 gas**)

Alongside these precompiles, QIP-20 specifies a canonical smart-contract custody kit (`QuantumAlgorithmRegistry` with append-only immutable slots, `HybridQuantumVault` supporting `SSTORE2` and `CalldataHashOnly` modes, primary hash-based `SLH-DSA-128s` spending, opt-in dual-PQ `ML-DSA + SLH-DSA-128s` threshold/AND-gate spending, one-way permanent classical ECDSA retirement, and a 3-day timelocked `SLH-DSA-128s` cold guardian, plus deterministic `CREATE2` `VaultFactory`). Together, they enable immediate institutional and user post-quantum custody on Quai EVM with zero consensus-layer PoEM rewrite and verified bit-for-bit cross-client determinism between `quai-rust` and `go-quai`.

---

## 2. Motivation

Quai Network's Proof-of-Entropy-Minima (PoEM) merged proof-of-work consensus (`KawPoW`, `SHA-256d`, `Scrypt`, `Blake3`) is hash-only and has no continuously exposed elliptic-curve validator committees. However, user accounts on Quai EVM rely on `secp256k1` ECDSA (`ecrecover`), which is broken by Shor's algorithm on a Cryptographically Relevant Quantum Computer (CRQC).

### 2.1 Two Distinct Quantum Threat Timelines
Quantum migration does not face a single cliff; it faces **two separate deadlines**:
1. **Long-Exposure Attacks (Days per Key — Near-Term Deadline):** An early quantum machine needing hours or days to recover one `secp256k1` private key already threatens **exposed public keys** — reused Quai EOAs and treasuries, AuxPoW `MuSig2` quorum keys, the `MuHash3072` UTXO root, and Harvest-Now-Decrypt-Later (HNDL) traffic on Qi BIP-47 channels and P2P transports. QIP-20 and BIP-47 v2 address this nearer deadline first.
2. **Confirmation-Race Attacks (Seconds per Key — Later Deadline):** Attacking a fresh, previously unexposed public key during mempool transit before a 5-second Quai zone block confirms requires orders of magnitude faster quantum execution. Everyday high-TPS payment compression sits on this later timeline.

### 2.2 Design Drivers
1. **151-Bit Address Truncation Ceiling:** Standard 20-byte Quai addresses reserve 9 bits for shard routing and ledger selection (`byte[0]` = `(region << 4) | zone`, `byte[1] & 0x80` = ledger bit), leaving 151 bits of hash entropy. Committing to a full **32-byte Keccak-256 hash** of the PQ public key inside a Quantum Vault restores full $2^{128}$ quantum preimage resistance (Grover $2^{n/2}$) and $\sim 2^{85}$ generic quantum query collision resistance (BHT/CNS $2^{n/3}$).
2. **Independent Security Assumptions (Primary Hash Spending & Dual-PQ AND-Gate):** Keeping `SLH-DSA-128s` *only* as a 3-day delayed recovery guardian protects against lost keys, but **cannot stop an immediate drain** if a future mathematical or implementation flaw compromises ordinary lattice (`ML-DSA`) spending. QIP-20 therefore supports both:
   - **Primary `SLH-DSA-128s` treasury vaults (`algId = 3`)**: zero lattice dependence (~287k live hybrid / ~273k live pure hash-only gas; ~790 ms off-chain signing, 7,856 B signature — practical for high-value treasury transfers).
   - **Dual-PQ (`ML-DSA + SLH-DSA-128s`) threshold / AND-gate policy**: everyday hot transfers below `dualPqThresholdWei` remain fast (~133k live gas via `ML-DSA-44`), while any transfer `>= dualPqThresholdWei`, any arbitrary contract call (`data.length > 0`), policy modification, or all spends (when `threshold == 0`) strictly require **both** a lattice (`ML-DSA`) and an independent hash-based (`SLH-DSA-128s`) signature.
3. **Permanent One-Way Classical Retirement:** `HybridQuantumVault` provides `retireClassicalAuthority()` / `retireClassicalAuthorityCalldataPK()` (Algorand-style permanent rekeying semantics, stronger than revocable EIP-7702 delegation), preserving the live vault address while permanently zeroing `ecOwner`, clearing `hybridMode`, and blocking classical ECDSA from ever being re-enabled.
4. **Stateless Baseline & Bandwidth-vs-CPU Agility:** QIP-20 uses 100% stateless NIST FIPS 204/205 schemes (`ML-DSA`, `SLH-DSA`) today and preserves an append-only registry (`slots 4+`) for future candidates as trade-offs clarify — e.g., `Falcon / FN-DSA` (FIPS 206 in development, 666 B lattice bandwidth win), revised NIST Round 3 `MAYO-2` (2,928 B pk / 239 B sig suited to `SSTORE2`; requires fresh benchmarking against revised parameters rather than pre-cryptanalysis 4,368 B / 216 B figures), or `SQIsign` (200 B sig but 5.01 ms verify — ~68× slower than `ML-DSA-44`'s 0.074 ms, suitable only for low-verify, bandwidth-scarce niches). For Qi UTXOs, `ML-DSA-44` remains the standardized baseline while future Qi outputs can carry per-output scheme binding to support compact hash-based schemes like `SHRINCS` (48 B pk + 548 B min sig / 5,777 B fallback) if published-implementation backup-restore and failover trials validate safe wallet ergonomics.
5. **EVM Gas Efficiency via `SSTORE2`:** Storing large lattice public keys (1,312–1,952 B) once as `STOP`-prefixed `SSTORE2` runtime bytecode (`EXTCODECOPY`) cuts execution gas to ~133.9k live L1 gas per `ML-DSA-44` hybrid spend, whereas 32-byte `SLH-DSA-128s` primary keys are even cheaper in `CalldataHashOnly` mode.

---

## 3. Specification

### 3.1 Fork Activation & Mainnet Preservation

Activation is controlled **exclusively** by the chain schedule (`ForkSchedule.pq_precompiles` in `quai-rust`, `ChainConfig.PQPrecompilesBlock` in `go-quai`, zone block height):

- On `colosseum` (mainnet) and existing testnets (`garden`, `orchard`, `lighthouse`), `pq_precompiles = u64::MAX` / `nil` (disabled). Before activation, calls to `0x0100..=0x0103` execute as ordinary empty accounts with zero behavioral change to historical replay, gas accounting, or access lists.
- On `--network local` / private devnets, activation is configured strictly via the chain schedule (e.g., `0` or an explicit private activation height). No compile-time Cargo feature or build flag may override the chain schedule.

### 3.2 Precompile Addresses & Quai Shard Translation

| Precompile | Canonical Address | Zone-Local Address (`loc = [r, z]`) | Standard | Fixed Gas |
| :--- | :--- | :--- | :--- | ---: |
| `VERIFY_MLDSA44` | `0x0000000000000000000000000000000000000100` | `0x<rz>000000000000000000000000000000000100` | NIST FIPS 204 (`ML-DSA-44`) | `12,000` |
| `VERIFY_MLDSA65` | `0x0000000000000000000000000000000000000101` | `0x<rz>000000000000000000000000000000000101` | NIST FIPS 204 (`ML-DSA-65`) | `18,000` |
| `VERIFY_SLHDSA128S` | `0x0000000000000000000000000000000000000102` | `0x<rz>000000000000000000000000000000000102` | NIST FIPS 205 (`SLH-DSA-SHAKE-128s`) | `85,000` |
| `VERIFY_MLDSA87` | `0x0000000000000000000000000000000000000103` | `0x<rz>000000000000000000000000000000000103` | NIST FIPS 204 (`ML-DSA-87`, CNSA 2.0) | `24,000` |

**Quai Shard Translation Rule:** Consistent with `go-quai`'s `EVM.precompile` (`core/vm/evm.go`) and `StateDB.PrepareAccessList`:
1. Any 20-byte address `a` satisfying `a[1..18] == [0; 17]`, `a[18] == 0x01`, and `a[19] <= 0x03` translates to the active zone's prefix `a[0] = (region << 4) | zone` when `pq_precompiles` is active.
2. Note that `a[1] == 0x00`, preserving Quai's ledger bit (`bit 7 == 0` for Quai EVM, never colliding with Qi ledger addresses where `a[1] & 0x80 != 0`).
3. Both the canonical `0x00..010N` and zone-prefixed `<prefix>..010N` forms are pre-warmed in `PrepareAccessList` (8 addresses added to the warm set, 26 active precompile forms total when active) and excluded from `quai_createAccessList` traces.

### 3.3 Input/Output ABI & Cryptographic Semantics

All four precompiles follow an EIP-8051-compatible tightly packed input layout (`msg32 || pk || sig`) and pure-mode NIST verification with an **empty context string (`ctx = ""`)**:

| Precompile | `msg` (B) | `pk` (B) | `sig` (B) | Exact Input Length (B) | Verification Call |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `0x0100 VERIFY_MLDSA44` | 32 | 1,312 | 2,420 | **3,764** | FIPS 204 `ML-DSA.Verify(pk, msg, sig, ctx="")` |
| `0x0101 VERIFY_MLDSA65` | 32 | 1,952 | 3,309 | **5,293** | FIPS 204 `ML-DSA.Verify(pk, msg, sig, ctx="")` |
| `0x0102 VERIFY_SLHDSA128S` | 32 | 32 | 7,856 | **7,920** | FIPS 205 `slh_verify(msg, sig, ctx="", pk)` (`SLH-DSA-SHAKE-128s`) |
| `0x0103 VERIFY_MLDSA87` | 32 | 2,592 | 4,627 | **7,251** | FIPS 204 `ML-DSA.Verify(pk, msg, sig, ctx="")` |

**Execution & Return Rules:**
1. **Gas Check First:** If `supplied_gas < required_gas`, execution halts immediately with `OutOfGas`, consuming all supplied gas and returning empty output.
2. **Fixed Gas Charge:** Otherwise, exactly `required_gas` is deducted regardless of input length or verification outcome.
3. **Output Encoding (32 bytes, big-endian boolean word):**
   - If `input.len() == exact_input_len`, `pk` decodes cleanly, and cryptographic verification succeeds -> returns `0x0000...0001` (32 bytes).
   - If `input.len() != exact_input_len`, `pk` or `sig` fails canonical decoding, or verification fails -> returns `0x0000...0000` (32 bytes) **without reverting**.

### 3.4 Gas Schedule Calibration & Bandwidth-vs-CPU Asymmetry

Empirical single-core median verification latency on reference Apple M1 Pro hardware (`darwin/arm64`) against `ECRECOVER` (`0x01`, 3,000 gas):

| Precompile / Candidate | Signature Size | Pure Rust / C Verify | Pure Go Verify | Ratio vs. Go `ecrecover` | Fixed Gas |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `0x01 ECRECOVER` | 65 B | 72.5 µs | 177.8 µs | 1.00× | `3,000` |
| `0x0100 VERIFY_MLDSA44` | 2,420 B | 73.8 µs | 76.1 µs | 0.43× | **`12,000`** |
| `0x0101 VERIFY_MLDSA65` | 3,309 B | 117.6 µs | 133.5 µs | 0.75× | **`18,000`** |
| `0x0102 VERIFY_SLHDSA128S` | 7,856 B | 714.4 µs | 1,085.4 µs | 6.10× | **`85,000`** |
| `0x0103 VERIFY_MLDSA87` | 4,627 B | ~160 µs | 210.7 µs | 1.19× | **`24,000`** |
| *Ref (future): `MAYO-2` Round-3* | *239 B* | *42.0 µs (NEON) / 624 µs (opt C)* | — | *0.24× (NEON)* | *(unstandardized; `99.9k` SSTORE2 hybrid / `96.4k` PQ-only under `~12k` Foundry mock)* |
| *Ref (future): `SQIsign-L1`* | *200 B* | *5,010 µs* | — | *~68× slower than ML-DSA-44* | *(unstandardized)* |

The fixed gas constants (`12,000 / 18,000 / 85,000 / 24,000`) incorporate a conservative DoS safety factor (~4–9× headroom over raw CPU time relative to CGO `secp256k1`) so a 50M-gas block filled purely with PQ precompile calls stays safely inside PoEM's 200 ms verification budget on commodity nodes. Note that `ML-DSA-87` raises security level within the *same* Module-LWE/SIS family as `ML-DSA-44/65`; primary `SLH-DSA-128s` (`0x0102`) and Dual-PQ remain the mechanisms that protect against a lattice-family break. Any future compact candidate (such as `MAYO-2` or `SQIsign`) must be benchmarked on real x86_64 and lower-end ARM verifiers and priced strictly on both calldata/witness bytes and worst-case verification CPU time.

---

## 4. Reference Smart Contracts (`contracts/quantum-vault/`)

QIP-20 ships a hardened Solidity reference kit compiled with `solc 0.8.26`, `evm_version = "paris"` (compatible both pre- and post-`MaxCodeSizeForkHeight`), `optimizer_runs = 200`, `--via-ir`:

1. **`QuantumAlgorithmRegistry.sol`**: Maps core algorithm IDs (`1 = ML-DSA-44`, `2 = ML-DSA-65`, `3 = SLH-DSA-128s`, `4 = ML-DSA-87` CNSA 2.0) to QIP-20 precompiles with strict byte-length enforcement. **Custody Trust Model**: all registered entries (including core slots `1..=4` and the `SLH-DSA-128s` verifier) are **permanently immutable once registered**; governance is strictly append-only (`registerAlgorithm` for new future IDs `5+` only, plus optional permanent governance renunciation) and can never overwrite, redirect, or disable an existing verifier.
2. **`HybridQuantumVault.sol`**:
   - Stores PQ public keys in `STOP`-prefixed `SSTORE2` runtime bytecode (`EXTCODECOPY`), or supports `CalldataHashOnly` mode, always verified against the vault's 32-byte `pqPubKeyHash`.
   - Supports **primary hash-based `SLH-DSA-128s` spending** (`pqAlgId = 3`, zero lattice dependence) and **CNSA 2.0 Level-5 `ML-DSA-87` (`pqAlgId = 4`)** in addition to `ML-DSA-44` (`1`) and `ML-DSA-65` (`2`).
   - Supports an opt-in **dual-PQ AND-gate spending policy** (`configureDualPqPolicy` / `configureDualPqPolicyCalldataPK`, `executeDualPQSSTORE2PK` / `executeDualPQCalldataPK`):
     - Policy changes require **both** primary owner auth and a live `SLH-DSA-128s` guardian signature (proving the cold key works before locking funds and preventing a compromised primary lattice key from weakening the policy).
     - When `dualPqEnabled` is true, any spend with `value >= dualPqThresholdWei || data.length > 0` (or *every* spend when `dualPqThresholdWei == 0`) reverts single-PQ `executeSSTORE2PK` / `executeCalldataPK` (`DualPQRequired`) and requires domain-separated `EXEC_DUAL_PQ_DOMAIN` co-signatures from both the primary PQ key and `slhGuardianPubKey`. Unilateral single-PQ `rotateOwnerKeys*` is likewise blocked (`DualPQRequired`) while dual-PQ protection is active.
   - Provides full feature parity across both `SSTORE2Code` and `CalldataHashOnly` modes for spending, dual-PQ policy/execution, owner key rotation, guardian veto, and one-way permanent classical authority retirement (`retireClassicalAuthority` / `retireClassicalAuthorityCalldataPK`).
   - Enforces EIP-2 low-S (`s <= secp256k1.N / 2`, `v in {27, 28}`) ECDSA verification, strict domain separation across every action type (`EXEC_DOMAIN`, `EXEC_DUAL_PQ_DOMAIN`, `DUAL_PQ_POLICY_DOMAIN`, `ROTATE_DOMAIN`, `CANCEL_DOMAIN`, `GUARDIAN_DOMAIN`, `RETIRE_CLASSICAL_DOMAIN`), Checks-Effects-Interactions, and a storage reentrancy lock.
   - Supports an optional 32-byte `SLH-DSA-128s` cold guardian with a mandatory minimum **3-day (`259,200 s`) timelock** and owner cancellation veto.
3. **`VaultFactory.sol`**: Deterministic `CREATE2` deployment + counterfactual address prediction (`computeVaultAddress`) enabling off-chain Quai shard-prefix salt grinding.

---

## 5. Cross-Client Test Vectors, Reorg Parity & Networked Execution Parity

1. **Precompile Unit Vectors (`fixtures/protocol/pq_precompiles.json`)**: 36 deterministic vectors (9 per precompile across `0x0100..=0x0103`), verified identically in `quai-rust` (`fips204` + `slh-dsa`) and `go-quai` (`core/vm/contracts_pq_test.go`, `cloudflare/circl`).
2. **Two-Client Activation & Reorg Fixture (`fixtures/protocol/qip_a_two_client_reorg.json`)**: Replays identical raw protobuf transactions through both `quai-rust` (`crates/quai-execution/tests/qip_a_two_client_parity.rs`) and `go-quai` (`core/qip_a_two_client_parity_test.go`) across **12 blocks and 26 distinct transactions** — pre-activation (H=3–4), activation (H=5), SSTORE2 `ML-DSA-44` + forged revert + retirement + Dual-PQ `ML-DSA-44 + SLH-DSA-128s` + CNSA 2.0 `ML-DSA-87` (`0x0103`: `190,768` hybrid / `174,927` PQ-only gas) lifecycle (Fork A H=5–10), reorg across activation boundary (`H=10 -> H=4`), and CalldataPK + primary hash-only `SLH-DSA-128s` treasury spends (Fork B H=5'–8'), asserting bit-for-bit equality on `status`, `gas_used`, typed `receipt_rlp`, `receipt_root`, and MPT `evm_root`.
3. **Networked Two-Client Execution Parity & PoEM `HeaderChain` Fork Choice (`go-quai` ↔ `quai-rust` over `/quai/1.0.0` libp2p)**:
   - *59-block / 58-tx execution parity run:* 3 live OS processes (`quai-node` A, `quai-node` B, and a `go-quai` libp2p + EVM + Trie + HTTP JSON-RPC peer over `/quai/1.0.0`, verified via `admin_peers`) synced all four precompiles (`0x0100..=0x0103`, loopback `ML-DSA-87` gas `191,305` / `174,881`), Dual-PQ, and primary `SLH-DSA-128s` with **0 execution divergences**.
   - *PoEM `HeaderChain` Fork Choice, Orphan Eviction, & Receipt-Field Comparisons:* Two distinct-PeerID `quai-node` instances forked from a verified identical common ancestor (`#0..#5`, `0xaaecf1c2...`) and peered over `/quai/1.0.0` with a `go-quai` LevelDB peer running unmodified production `core.HeaderChain.CalcOrder`, `core.HeaderChain.TotalLogEntropy`, and `core.HeaderChain.SetCurrentHeader`. Go matched Rust's PoEM entropy bit-for-bit, rejected a lighter Fork B probe (`#7`, `381.7e18 < 540.2e18`), reorged `#9 -> #10` (`540.2e18 -> 637.9e18`) via `HeaderChain.SetCurrentHeader` (`rawdb.FindCommonAncestor` `#5`), exercised orphan eviction on Go (`quai_getTransactionReceipt == null` for all 4 Fork-A-only txs, matching Rust Node B's final Fork-B view), retained all 4 common txs, and passed **`273` matching field comparisons across the tested receipts** against `quai-node` B RPC with **0 divergences (`18.52 s`)**. *(The Go harness constructs its RPC JSON response itself and this fixture does not exercise conditional production fields such as `outboundEtxs` or legacy `root`; feeding both branches through unmodified full `go-quai` and `quai-rust` import paths remains the next full-node consensus integration milestone.)*
4. **Authenticated Hybrid `X25519 + ML-KEM-768 + ML-DSA-44` Transport & Operator-Configurable Production Stratum Listener (`crates/quai-network/src/pq_transport.rs`, `crates/quai-node/src/stratum/server.rs`, `cli.rs`, `config.rs`, `node.rs`)**: Opt-in 1-RTT hybrid KEM + `AES-256-GCM` framed transport with `ML-DSA-44` static endpoint authentication (`266.9 µs` avg ephemeral crypto handshake, `640 µs` live TCP handshake, `68.0 MiB/s` encrypted TCP throughput, suite `0x02` reserved for `HQC`). Operator-configurable via CLI (`--stratum-pq-kawpow-addr`, `--stratum-pq-identity-file`) and TOML config (`stratum.pq_kawpow_addr`, `stratum.pq_identity_file`) with persistent `<datadir>/stratum/pq_identity.seed` created owner-only (`0600`) from the first write via unique temp file + `file.sync_all()` + non-overwriting `hard_link` + fail-closed parent-dir `sync_all()` (normalizing bare relative paths to `"."` and propagating directory-sync errors rather than reporting success), a guaranteed-distinct `.pub` pin path (`pq_identity_pub_path`), and `admin_nodeInfo` discovery (`pqKawpowAddr`, `pqServerPubKey`). Verified in `stratum_pq_transport.rs` (`3/3` tests: seed mode/concurrency/`.pub`-collision/dir-sync error-propagation hardening, live authenticated PQ handshake / MITM `PeerAuthFailed` / fail-closed classical plaintext rejection, and a binary-level restart test confirming a miner's pre-restart pinned `ML-DSA-44` key stays valid after full `quai-node` restart while classical `kawpow_addr` coexists unchanged). Production libp2p P2P continues using Noise until integrated.

---

## 6. Security Considerations & Governance Boundaries

- **No State Mutation / Reentrancy:** All QIP-20 precompiles are pure deterministic functions safe for `STATICCALL`.
- **No Signature Malleability on Hybrid Path:** `HybridQuantumVault` rejects high-S ECDSA signatures (`s > N/2`) and non-standard `v`, while NIST FIPS 204/205 signatures are non-malleable by construction.
- **Lattice-Break Defense-in-Depth:** High-value treasuries can either run primary `SLH-DSA-128s` (`algId = 3`, zero lattice assumption) or enable `dualPqEnabled` (`ML-DSA + SLH-DSA-128s` AND-gate), preventing an instant drain even if a lattice break occurs faster than the 3-day guardian timelock.
- **Guardian Compromise Mitigation:** Because `initiateGuardianRecovery` enforces at least 3 days before `finalizeGuardianRecovery`, an active vault owner can cancel an unauthorized guardian recovery via `cancelGuardianRecovery*`.
- **Dormant Legacy EOAs (BIP-361 Class Governance Boundary):** QIP-20 enables active holders to migrate into quantum-safe custody without waiting for consensus sunset rules. However, if a dormant legacy ECDSA holder returns only *after* classical ECDSA signatures become forgeable and never published an advance commitment, a validating node cannot distinguish the legitimate holder from a CRQC attacker presenting an identical signature. Any future migration window, commitment requirement, or freeze/sunset policy for unmoved legacy funds is therefore an explicit **protocol and governance decision**, not something QIP-20 alone solves.
- **Zero Mainnet Consensus Risk:** All precompiles are gated strictly behind the chain fork schedule (`u64::MAX` / `nil` on `colosseum`), preserving 100% consensus and RPC parity with `go-quai v0.57.0`.

---

## 7. Backwards Compatibility

QIP-20 is strictly backwards-compatible with all existing Quai transactions, smart contracts, and RPC methods prior to the fork height. Existing EOAs continue operating unchanged and may migrate funds into `HybridQuantumVault` contracts immediately upon activation without protocol flag days.
