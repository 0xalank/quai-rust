# Compact hash-based signatures for QUAI and Qi

**Offline research, 17 December 2026.** For a stored QUAI public key, compact19 was the fastest signer under 1,500 signature bytes. For a self-contained Qi public key and signature, compact18 gave the faster signing time and compact18-v gave the stronger verification margin. All four profiles had median and p95 verification under 50 µs. Every profile had some slower observations. This experiment establishes no maximum latency or security level.

## Apple M1 Pro measurements

| Profile | Signature B | With key B | Setup s | Sign median ms | Verify median µs | p95 µs | p99 µs | Max µs | Under 50 µs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Tree18 control | 2,036 | 2,068 | 5.55 | 47.5 | 28.4 | 31.4 | 39.0 | 67.7 | 997/1,000 |
| compact18 | 1,460 | 1,492 | 27.20 | 201.8 | 42.1 | 45.0 | 55.7 | 81.1 | 981/1,000 |
| compact18-v | 1,460 | 1,492 | 20.94 | 351.1 | 35.3 | 38.8 | 47.6 | 83.4 | 992/1,000 |
| compact19 | 1,492 | 1,524 | 52.90 | 48.6 | 40.7 | 43.4 | 47.6 | 130.6 | 990/1,000 |
| compact19-q24 | 1,492 | 1,524 | 52.47 | 2,500.8 | 41.2 | 44.1 | 60.0 | 87.2 | 979/1,000 |

[Raw data and summaries](../../results/bgs-compact-20261217/) include one setup per profile and 31 signed digests per key, except compact19-q24 with 11. Each profile cycles through those signatures for 1,000 verifications. Sign times include counter search, graph regeneration and the outer signature. Cached public Merkle nodes take 8 MiB at height 18 or 16 MiB at height 19. No per-signature secret state is persisted. Verification uses no per-key tree cache. Both sides reuse a fixed, public parameter table.

The 32-byte public key consists of a 16-byte public seed and a 16-byte Merkle root. The size goal applies to cryptographic payloads only. For compact18 and compact18-v, 1,460 signature bytes plus the 32-byte key leaves seven further bytes while staying strictly under 1,500. Real serialized transactions include other fields. A stored QUAI key avoids transmitting it again. The Qi prototype can use one signature for several inputs under one key. Independent keys each need a separate authorization.

These experimental profiles have no standard or independent security review. The 2²⁰ model assumes at most 1,048,576 signatures per key, one sixteenth of Tree18's 2²⁴ budget. Matching Tree18's modeled lifetime cost much more signing time in this sample. Keep [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) as a standardized comparison. The [earlier run](README.md) measured ML-DSA-44 at 0.274 ms signing and 84.6 µs verification. Its 2,420-byte signature is larger and the signing operation is much faster.

The machine ran macOS 26.3 with Rust 1.95.0 and SHA-256 acceleration. Work was serial on a shared host. The one-minute load average was 4.66 at start and 5.01 at finish. Percentiles use nearest rank. The 50 µs test times cryptographic verification of a precomputed digest. It excludes digest construction, state access, contract execution and transaction parsing. Tail latencies, invalid paths, independent devices, cold caches and a second client all matter for fee calibration.

## Verification and restore checks

The [Python verifier](compact_check.py) accepted 104 full-size benchmark signatures and rejected 1,248 modified inputs. The [restore test](src/compact_ledger.rs) rebuilt the entire compact19 and compact18 caches in another process using the original public fixture seeds. Both public keys and original signatures matched byte for byte, even after signing a different digest. The independent verifier accepted both additional signatures and rejected 24 more modified inputs. Rust also checked that four changed vault digests and five changed Qi digests failed. See the [restore log](../../results/bgs-compact-20261217/restore.txt).

The [new ledger fixtures](../../results/bgs-compact-20261217/ledger-input.json) use Cyprus 1. A mock compact19 vault took 191 CREATE2 salt attempts and a compact18 Qi routing address took 323 nonce attempts. The earlier Tree18 fixture took 309 and 165 attempts respectively. Search reuses a fixed signing key. It need not rebuild a signing tree with each trial.

## How signing works

The wallet signs the application digest with [BGS-CC](https://opencryptology.org/2026/2502). It then authenticates the recovered bottom public key with a constant-sum Winternitz signature and an ordinary Merkle path. The outer signing key for a given leaf always authenticates the same bottom public key. The implementation keeps the original QBG1 SHA-256 domain separation and allocates four distinct local suite IDs. No key or identifier is shared with Tree18.

The [wrapper](src/bin/compact.rs) applies the [constant-sum encoding studied by Zhang, Cui and Yu](https://opencryptology.org/2023/850). It interprets the **entire 128-bit** bottom public key as a rank and decodes that rank into the remaining steps of 21 or 22 hash chains. Each digit has a fixed maximum, and all digits add up to the same total. Distinct vectors of the same sum cannot dominate one another component by component. This removes the separate checksum and fixes the number of outer chain evaluations. The BGS-CC encoder still uses a four-byte rejection counter. That counter belongs to the signature and requires no persistent wallet state.

Both signing and verification use a precomputed table of public suffix counts. The verifier never searches counters. This design preserves the hash output length and does not drop message binding. The independent verifier uses inclusion-exclusion to unrank the outer code while Rust uses dynamic programming. The table stores 238,560 bytes of u128 entries for the 21-chain case and 213,312 for the 22-chain case, excluding allocator overhead. It can be shared across keys of the same profile.

| Profile | Local ID | Quota model | Bottom row | Height | Chains × maximum step | Verification sum | Signature breakdown in bytes |
|---|---:|---:|---:|---:|---|---:|---|
| compact18 | 20 | 2²⁰ | 28203 | 18 | 21 × 127 | 709 | 20 + 816 + 336 + 288 |
| compact18-v | 21 | 2²⁰ | 28189 | 18 | 22 × 95 | 605 | 20 + 800 + 352 + 288 |
| compact19 | 22 | 2²⁰ | 31133 | 19 | 21 × 127 | 709 | 20 + 832 + 336 + 304 |
| compact19-q24 | 23 | 2²⁴ | 18775 | 19 | 21 × 127 | 709 | 20 + 832 + 336 + 304 |

The four byte counts are randomizer plus counter, BGS-CC openings, Winternitz values and Merkle siblings. Bottom parameters come from the pinned [2²⁰ table](https://github.com/BlockstreamResearch/SPHINCS-Parameters/blob/b84af7a921639217e6f5e3368294bca5facd735a/bgs_cc/q20_sets.csv) and [2²⁴ table](https://github.com/BlockstreamResearch/SPHINCS-Parameters/blob/b84af7a921639217e6f5e3368294bca5facd735a/bgs_cc/q24_sets.csv). The wrapper parameter pairs and corresponding benchmarks are local research choices.

## Account and UTXO use

**QUAI.** A [vault](../../contracts/quantum-vault/src/HybridQuantumVault.sol) can store the public key once. On repeated calls, the signature is the incremental cryptographic payload. The design would need an activated verifier and an authorized way to migrate an existing balance. In [VaultFactory](../../contracts/quantum-vault/src/VaultFactory.sol), the factory, deployment salt and initialization code determine the new vault address. Changing a salt does not move existing funds.

**Qi.** A sender creates a UTXO whose lock must select a verification scheme and bind the full key commitment. A spend should include one full-transaction authorization per distinct committed owner, with each input bound to the correct witness. The [Rust address prototype](../../crates/quai-primitives/src/bip47_pq.rs) hashes the public key and a nonce to find the routing bits. The [alternate salted commitment](src/bin/group.rs) derives a routing hint from a separate full-length output commitment. Its 34-byte opening per input and group framing are extra. Neither the 20-byte route nor an uncommitted choice of signature family provides the full authorization.

[Offline Tree18 examples](../../results/tree18-check-20261217/examples.json) cover three regions and three zones using one public test key. The first byte selects the region and zone. The top bit of the second byte selects QUAI (0) or Qi (1). A uniform hash hits a specified combination with probability 1/512 per trial. The QUAI examples use mock registry and factory addresses, an unassigned test algorithm ID 240, the local compiled vault and CREATE2. They are counterfactual and cannot be deployed using the current registry configuration. The Qi examples exercise both a nonce search and the separate salted routing-hint rule. These samples do not indicate active zones or usable destinations. **Never send funds to a fixture address.**

## Security work remaining

The cache stores public nodes only. Losing it requires recomputation. Stateless signing still assumes a finite lifetime of signed messages, including use on other devices, abandoned transactions and off-chain signatures. A chain nonce cannot enforce that total. Deployment would require conservative key lifetimes, separate signing domains, rotation and recovery that account for backups and concurrency.

The [independent coverage calculation](coverage_bound.py) evaluates the K=1 forward-disclosure model in Ren and Yu, equations 21–28 and 31. It groups exact integer inclusion-exclusion terms by avoidance counts. For more than 24 local histories it uses lower zero and upper one when a target slot was visited. Nonnegative matrix calculations use 320-bit fixed-point outward rounding. The omitted binomial tail is bounded by the factorial moment. Decimal bit figures are rounded displays of the integer intervals in the evidence file.

The [integer bounds](../../results/bgs-compact-20261217/coverage.jsonl) reproduced the five source rows to three decimals. The resulting negative base-two logarithms were 128.002 for Tree18, 128.003 for compact18, 128.011 for compact18-v, 128.018 for compact19 and 128.003 for compact19-q24. The Tree18 interval also matched a direct summation over all 833 target codewords.

This calculation bounds a single event for an independent raw target under the paper's idealized assumptions. It does not establish a security category or a concrete quantum cost of forgery. The 2²⁰ and 2²⁴ limits are model inputs. The benchmark has no use counter or enforcement.

Before any activation, specify the complete byte-level suite and its chosen-message security target across many wallets. Establish the reduction for the concrete PRFs, hash domains, message randomization, rejection sampling, constant-sum leaf authentication and Merkle tree with quantum-accessible hash functions. Review all signatures accepted by verification, including those the signer would never generate. Require independent cryptographic review, public test vectors, hardened wallet implementations, fee and worst-case verification measurements, and matching Go and Rust block-import, activation and reorg tests. A signature benchmark cannot establish safety for funds.

## Reproduction

From this directory use the pinned Cargo workspace and Python 3.10 or newer. The first build needs the pinned crates available. The benchmark creates disposable keys, runs the release tests, checks smoke signatures with a second implementation and saves input and output hashes. A full run took about 3½ minutes on this Mac. The last two lines run additional checks after the timing loop.

```sh
out="../../results/bgs-compact-$(date -u +%Y%m%dT%H%M%SZ)"
sh compact.sh "$out"
python3 -B coverage_bound.py "$out/compact.jsonl" > "$out/coverage.jsonl"
sh ledger_check.sh "$out"
```

To also check the pinned public parameter rows, run `python3 -B compact_summary.py "$out" /path/to/q20_sets.csv /path/to/q24_sets.csv` on those two CSVs from the links above. The script verifies both SHA-256 digests before comparison. To include Tree18 in the coverage calculation, pass the original [vectors.jsonl](../../results/bgs-cc-20261217-full/vectors.jsonl) as an additional argument.

The optional ledger check uses Node, the existing SDK's noble hashes, Foundry cast and the compiled HybridQuantumVault artifact in the surrounding client checkout. It uses a mocked factory, registry and chain ID 9001. The two digest layouts follow [computeDigest](../../contracts/quantum-vault/src/HybridQuantumVault.sol) and [QiPqTransaction::sighash](../../crates/quai-primitives/src/qi_pq.rs). A production design should explicitly commit to the new policy and suite, enforce canonical witnesses and bind the key to the stored policy. These synthetic examples perform no transaction submission, balance validation, consensus validation or real wallet recovery.

The timed source is archived as `timed-compact.rs` with a path-adjusted hash manifest. The later restore test adds a test-only module. The rebuilt release executable had the same SHA-256 digest as the timed binary.
