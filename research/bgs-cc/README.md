# QUAI and Qi signature experiments

Offline research on upgrading existing accounts and UTXOs. The Cargo workspace here is separate from the client. All secrets, salts and messages are public, reproducible fixtures. Never use these keys for funds.

See the [compact successor experiments](COMPACT.md) for the 1,460-byte and 1,492-byte profiles, shard routing, seed-only rebuild and verification latency measurements.

## Results on 17 December 2026

Apple M1 Pro, macOS 26.3, Rust 1.95.0 release, RustCrypto SHA-256 with ARM acceleration. The [local raw measurements](../../results/bgs-cc-20261217-full/) are excluded from Git. The experiment keeps ML-DSA-44 as the deployment baseline. The two most useful research directions are a cached hash-based signer for repeated QUAI calls and distinct Qi receive commitments for one spending key.

### Repeated signing

All figures are measured. Times are medians except setup, which was measured once per BGS key. Lower values are better. The ML-DSA rows include public-key parsing on verification. The BGS public key is 32 bytes in every row. Each signature is over a fixed-width 32-byte digest. No vault execution or chain throughput is included.

| Profile | Signature B | Setup ms | Retained KiB | Sign ms | Sign p95 ms | Verify µs | Verify p95 µs |
|---|---:|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | 2,420 | — | 0 | 0.274 | 0.964 | 84.6 | 96.5 |
| ML-DSA-65 | 3,309 | — | 0 | 0.470 | 1.403 | 134.9 | 157.2 |
| 128-24 | 2,228 | 44,970 | 131,072 | 2,211 | — | 17.3 | 18.5 |
| 128s | 5,956 | 10.8 | 16 | 73.6 | 86.6 | 91.6 | 101.8 |
| 128f | 15,412 | 0.174 | 0.25 | 4.37 | 5.18 | 261.9 | 343.1 |
| **tree18** | **2,036** | 5,706 | 32 | **53.4** | 55.1 | **28.0** | 32.0 |
| tree19 | 1,876 | 11,604 | 32 | 119.5 | 133.0 | 26.0 | 28.7 |
| split20 | 2,532 | 22.0 | 32 | 42.7 | 45.6 | 38.6 | 41.5 |
| skew20 | 2,532 | 178.7 | 256 | 23.3 | 28.7 | 38.3 | 42.9 |
| short22 | 3,108 | 2.68 | 4 | 14.5 | 15.9 | 50.3 | 61.0 |
| split22 | 2,388 | 44.4 | 64 | 78.6 | 92.9 | 35.4 | 42.1 |
| wide19 | 1,876 | 179.6 | 32 | 206.5 | 228.7 | 204.5 | 242.3 |

**QUAI choice.** With the key stored, tree18 saves 384 bytes per call versus ML-DSA-44 and took about a third of its verification time. Signing was about 195 times slower. A wallet that can afford a longer setup can shave off another 160 bytes with tree19. The two-level wide19 has the same signature size as tree19 and sets up in 180 ms. Its higher Winternitz base makes verification about eight times slower than tree19.

**Earlier comparison.** The [prior local benchmark](../../target/qbench14/faest-comparison/summary.csv) reported 4,170 bytes and 0.898 ms signing for FAEST-EM-128f and 7,856 bytes and 853 ms signing for SLH-DSA-SHAKE-128s. Those were separate runs with different libraries. The same-run ML-DSA controls are the timing reference here.

**Cache behavior.** Keeping all 8 MiB of tree18 reduced the signing median to 48.2 ms from 53.4 ms with 32 KiB. Without a cache, a single rebuild took 5.84 s. For tree19 the corresponding observations were 109.0 ms with 16 MiB, 119.5 ms with 32 KiB and 11.44 s for a rebuild. Cached and regenerated outputs were byte-identical on every paired test. The skew20 experiment moves three levels of work into the cached top tree. The signature and verification costs stay close to split20 while the warm signer takes about half as long. The cost is paid at setup or after cache loss.

**Paper replication.** The 128-24 key took 44.97 s to generate. For the same first digest, signing took 47.53 s uncached, 1.33 s fully cached and 1.37 s with 32 KiB retained. Rejection search ranged from 6.72 million to 141.42 million trials across five messages. The paper's mean is 62.91 million. In a separate portable SHA-256 pilot, setup took 240.61 s. The public key and all five signatures matched across backends. The pilot stopped after those five signatures and contributes no timings to the table.

ML-DSA has 155 signing samples per profile. The full-cache BGS rows have 31 each except 128-24 with five. The 32 KiB tree18 and tree19 rows have 21 paired samples each. Verification has 155 measurements per profile. See [all cache cuts and sample counts](../../results/bgs-cc-20261217-full/summary.csv).

### Search for smaller signatures

[screen.py](screen.py) evaluated 36,671 pinned q24 rows of height at most 24. The search allowed one to three layers, a uniform WOTS+ base of 4, 16 or 256, and a top height at most 22. With a fixed top height, the lower heights are as equal as possible. The cache holds at most 32 KiB. For each row, base and layer count, the search retains the feasible height split with the lowest modeled signing work. It minimizes bytes first, then signing, verification and setup work.

The limits below are research choices, expressed in modeled hash calls. They are independent of chain rules. Signing uses expected encoder work plus an upper allowance for computing the selected WOTS+ chains separately. Verification uses the paper's approximation. Every selected profile was then [benchmarked](src/bin/selected.rs) using 31 valid signatures and five verification passes per signature. The times are measured on the same host after the primary run.

| Priority | Setup / sign / verify limits | CSV line | Heights | Base | Sig B | Setup ms | Sign p50 / p95 ms | Verify p50 µs |
|---|---|---:|---|---:|---:|---:|---:|---:|
| Repeated key | 300M / 4M / 1,400 | 18957 | 19 | 16 | 1,860 | 11,455 | 129.7 / 140.4 | 27.4 |
| Frequent fresh keys | 100k / 500k / 1,600 | 31278 | 8 + 8 + 7 | 16 | 3,044 | 2.71 | 17.0 / 17.9 | 50.9 |
| Balanced fresh keys | 650k / 1.4M / 1,300 | 22339 | 10 + 10 | 16 | 2,516 | 21.9 | 46.0 / 50.5 | 39.1 |
| Minimum size | 5M / 8M / 5,000 | 18907 | 9 + 10 | 256 | 1,844 | 179.6 | 254.6 / 374.0 | 204.3 |

The last 16 bytes saved between the 1,860 and 1,844-byte variants came with a 7.45× verification cost. A wallet creating keys frequently could still prefer the much shorter setup. These are minima within the [screened space](../../results/bgs-cc-20261217-full/screen.csv). No global optimum or security-level equivalence follows.

Across both timed runs, the independent Python verifier accepted **632 BGS-CC vectors** and rejected **10,685 mutations**, excluding smoke tests. The [primary](../../results/bgs-cc-20261217-full/check.txt) and [follow-up](../../results/bgs-cc-20261217-full/selected-check.txt) logs include each test category.

### Qi spends

For 50 inputs controlled by 50 different keys, the smallest witness in this test took more than ten seconds to sign. Each row uses 50 pre-generated keys and one common digest. Setup and signing each have one observation. The verification figure is the median of 31 passes. The [full sweep](../../results/bgs-cc-20261217-full/qi.csv) also covers one and five distinct keys.

| Profile | Key + signature B | 50 witnesses B | Setup 50 ms | Sign 50 ms | Verify 50 ms |
|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | 3,732 | 186,600 | 6.29 | 18.7 | 4.26 |
| short22 | 3,140 | 157,000 | 137 | 722 | 2.55 |
| split20 | 2,564 | 128,200 | 1,107 | 2,170 | 1.95 |
| split22 | 2,420 | 121,000 | 2,210 | 4,022 | 1.80 |
| wide19 | 1,908 | 95,400 | 9,057 | 10,451 | 10.07 |

For 50 distinct funded commitments **deliberately created under the same key**, the separate experimental witness carries a 3-byte header, 50 group indices of 2 bytes each and 50 salts of 32 bytes each. These 1,703 bytes are payable on top of the public key and signature. [Measured results](../../results/bgs-cc-20261217-full/groups.csv) include all 50 opening checks. Signing has one observation per case and verification has 31.

| Shared key | Witness B | Sign ms | Verify µs |
|---|---:|---:|---:|
| ML-DSA-44 | 5,435 | 0.398 | 89.5 |
| short22 | 4,843 | 14.5 | 59.6 |
| split20 | 4,267 | 43.7 | 49.2 |
| tree19 | 3,611 | 122.5 | 34.3 |
| wide19 | 3,611 | 213.4 | 237.3 |

**Qi choice.** Start with the shared-key experiment under ML-DSA-44 for wallets willing to link their outputs when they spend. With five keys it took 20,363 bytes. At 50 separate keys it cost 188,303 bytes, an extra 1,703 bytes over the baseline. A reused, already visible ML-DSA-44 address costs 3,732 bytes under the simpler draft. Keep independent keys where isolation matters. For an independent-key hash alternative, short22 trades 16% fewer witness bytes and lower verification time for much slower wallet signing.

[Draft QIP-21](../../../qips/qip-0021.md) reports smaller stateful SHRINCS witnesses in its wallet pilot. That approach relies on durable single-use state and a fallback path after uncertain recovery. BGS-CC avoids a per-leaf reservation journal while retaining the per-key lifetime assumption. No wallet persistence or restore costs enter this benchmark.

## Design boundaries

**QUAI** can amortize the public key. The [vault](../../contracts/quantum-vault/src/HybridQuantumVault.sol) has a stored-key execution path and a path that takes the key in calldata. The stored-key comparison counts the PQ signature on a repeated call. Add the public key when it travels with the call. The digest must bind the chain, verifying contract, action, target, value, data and nonce. Keep rollback-safe key rotation, explicit recovery delays and permanent retirement of classical-only authority. A vault nonce alone cannot enforce a signature quota because users can sign unmined, replaced or off-chain messages.

**Qi** pays for witnesses across distinct authorities. The [Rust prototype](../../crates/quai-primitives/src/qi_pq.rs) deduplicates repeated addresses on one full-transaction digest. [Draft QIP-21](../../../qips/qip-0021.md) specifies deduplication by scheme and public-key commitment. With one key per address, a 50-input spend has between one and 50 signature checks. The independent-key measurements vary the number of checks and count the public key and signature per witness. They exclude outpoints, indices, fees, routing and transaction framing.

**Deployment** would require new activation rules, unambiguous scheme IDs, context separation and matching verification and gas or fee accounting in both clients. [QIP-20](../../../qips/qip-0020.md) and [QIP-21](../../../qips/qip-0021.md) are drafts. The [precompile list](../../crates/quai-execution/src/evm/precompile.rs) has four PQ entries and the [public fork schedule](../../crates/quai-primitives/src/spec.rs) leaves PQ precompiles disabled. This code changes neither. Legacy balances require an authenticated migration into a new policy. An uncommitted new key cannot by itself establish ownership of old funds.

## A separate Qi experiment

[The group program](src/bin/group.rs) tests a variation of the draft. Each new output carries a 32-byte commitment that binds the spending key to a 32-byte salt. The wallet keeps the salt private until spending the output. The existing 20-byte address provides a routing hint derived from this commitment with the location and ledger bits set. Verification requires the entire commitment from trusted UTXO state.

```text
lock_i = SHA256(receive_domain || SHA256(pk_g) || salt_i)
bindings = suite_u8 || group_count_u16 || (group_index_u16 || salt_32)[inputs]
digest = SHA256(spend_domain || counted_resolved_inputs || counted_outputs || bindings)
witness = bindings || (pk_g || signature_g(digest))[groups]
```

Both domains include the chain ID, region, zone and fixed suite. Each resolved input includes its outpoint, denomination and lock. The witness orders keys by first use. The verifier checks lengths, unique keys and outpoints, canonical indices, coverage, every opening and each signature on the same digest. The local format admits one suite per transaction. It uses its own test IDs.

The motivation is to give a wallet distinct receive commitments while permitting it to sign a consolidation once per underlying key. This makes the group public on spend and increases the impact of losing that key. Missing opening data can make outputs unspendable. A production wallet would need private high-entropy salts, authenticated recoverable derivation and restore testing. The public fixture salts provide no privacy. Repeating a visible key commitment already gives a cheaper witness under the draft. This design offers a different privacy tradeoff before spending. It cannot compress independent signers into one authority or retroactively regroup existing locks.

This is an authorization test. The harness creates 50 distinct routed inputs and one synthetic output. It omits balance checks, valid denomination conversion, exact chain serialization, state lookup, fee rules, replay and reorg handling. It does not demonstrate a valid block or a submit-ready transaction.

## BGS-CC implementation

[Ren and Yu, ePrint 2026/2502](https://opencryptology.org/2026/2502/versions/20261111T200545Z.pdf#page=16) describe the few-time signature, coverage model and costs. The [Rust code](src/bottom.rs) uses fixed-width big-endian encoding, a 32-bit counter, the threshold and rank tests, lexicographic constant-sum unranking, bottom-up graph regeneration and reverse route verification. A signature encodes the randomizer, counter, bucket and owner paths, guard and edge openings, then the [WOTS+ chains and Merkle paths](src/wrapper.rs) from bottom to top. A verifier evaluates only the supplied counter. Signing fails on exhaustion.

**QBG1** is a local SHA-256 instantiation. The authors' tables give targets for lengths and modeled cost. No author test vectors were available for this run. The choice of hash instantiation, deterministic PRFs, addresses, wrapper and encoding conventions requires its own review. Interoperability with another implementation is unknown.

- The public key is a 16-byte public seed and a 16-byte root. Hash inputs use a 64-byte prefix containing QBG1, a one-byte suite and the public seed, padded with zeros. The prefix state is reused. Truncated values take the first 16 bytes. [hash.rs](src/hash.rs) includes a comparison with ordinary SHA-256.
- Domain bytes 0x20, 0x21 and 0x22 separate the 32-byte message representative, encoder blocks and deterministic randomizer. The representative binds the randomizer, public root and a fixed 32-byte application digest. Tree roles 1 through 12 separate guard secrets, chains, links, edge operations, tree joins and the WOTS+ wrapper. The top two index bits share a byte with the six-bit coordinate. The 128f index is 66 bits.
- The [profiles](src/profile.rs) fix every parameter. The first three follow Tables 4 and 5. The other seven pair bottom rows from [Blockstream Research's q24 table](https://github.com/BlockstreamResearch/SPHINCS-Parameters/blob/b84af7a921639217e6f5e3368294bca5facd735a/bgs_cc/q24_sets.csv) with different wrappers. Their published model uses a lifetime budget of 2^24 signatures per key. The 128s and 128f model uses 2^64. Use counts apply across all devices and forks. None of these programs enforces such a lifetime.
- Section 2.3 bounds a coverage event. A coverage estimate alone cannot establish unforgeability, resistance to quantum queries, security under multi-user deployment or equivalence to [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) or [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). No independent security reduction, implementation audit, side-channel testing or wallet integration is claimed.

| Profile | Parameter source | Heights from bottom | WOTS+ base |
|---|---|---|---:|
| 128-24 | Paper | 22 | 4 |
| 128s | Paper | 7 × 9 | 16 |
| 128f | Paper | 22 × 3 | 16 |
| tree18 | q24 line 16666 | 18 | 16 |
| tree19 | q24 line 18986 | 19 | 16 |
| split20 | q24 line 22371 | 10 + 10 | 16 |
| skew20 | q24 line 22371 | 7 + 13 | 16 |
| short22 | q24 line 28534 | 8 + 7 + 7 | 16 |
| split22 | q24 line 28269 | 11 + 11 | 16 |
| wide19 | q24 line 18957 | 9 + 10 | 256 |

## Reproduction

Run from this directory with Cargo, rustfmt, Clippy, Python 3.9+ and shasum. A first build may fetch pinned crates. With dependencies available, prefix the invocation with `CARGO_NET_OFFLINE=true` for an offline run. The local run used cached dependencies after fetching RustCrypto's SHA-256 acceleration dependency.

```sh
sh run.sh
```

The second experiment runs the four finalists without a network connection once dependencies are available. Pass the pinned CSV to independently reproduce the parameter screen and check the four parameter rows. Omit the last argument to summarize the follow-up without repeating the screen.

```sh
out="../../results/bgs-cc-followup-$(date -u +%Y%m%dT%H%M%SZ)"
CARGO_NET_OFFLINE=true sh selected.sh "$out"
python3 -B selected.py "$out" /path/to/q24_sets.csv
```

The local archive includes this research package, fixture vectors and raw output. Links to the client, earlier benchmarks and QIPs refer to the surrounding checkout.

Use a new output directory for each invocation. The default is a UTC timestamp under `../../results/`. The primary runner checks formatting and lints, builds the release binaries, runs Rust tests and cross-checks smoke vectors before timing. It records hashes in `input.sha256` and `output.sha256`. Raw timings are in `raw.csv` and `groups-raw.csv`. The script produces `summary.csv`, `qi.csv`, `groups.csv` and `model.csv`. Results directories are local and ignored by Git.

[check.py](check.py) is an independent standard-library verifier of the QBG1 signature vectors. It receives trusted profile definitions in the JSONL. A production parser would have to choose parameters from the authenticated suite. The Python verifier checks BGS signatures and altered inputs. The group codec is covered by Rust tests only.

[model.py](model.py) reproduces the paper's equations 15–19 and 29–30. It checks signature sizes and signing and approximate verification counts against Tables 6 and 7. Tree work sums over layers for uneven heights. The counts treat a long compression as a single hash call and omit tuple encoding and integer operations. The measured signer separately computes the selected WOTS+ signature even when regenerating a complete tree. Model calls, SHA-256 block compressions and measured time are different quantities.

The top Merkle tree can be retained in full or cut down to the top ten levels. At a cut, the wallet regenerates the selected aligned subtree and checks its root before using the cached siblings. Removing every level makes the signer rebuild the top tree. The cache contains public nodes only. Pruning happens after key generation, so a smaller retained size does not reduce peak setup memory. Reported buffer lengths exclude allocator overhead and process memory. The signer recomputes lower trees and bottom graphs.

Every sign sample covers the complete 32-byte digest signing operation. Setup includes deterministic key generation. Validation includes public-key parsing for ML-DSA and uses a precomputed, fixed suite table for BGS. I/O, negative checks and application digest formation are outside the primitive timings. The separate group program includes digest formation, binding and record serialization in signing and checks all the openings during verification. All timed work is serial on a shared 10-core, 16 GiB host. The one-minute load average moved from 7.17 to 5.71 over the primary run. No processor affinity or frequency pinning. Sample quantiles are empirical, with nearest-rank p95 reported at 20 samples or more. The same 155 verification slots cycle through each profile's valid signatures. Each Qi case measures one signing pass and 31 verifications of that pass.

The reference PDF SHA-256 is `1c976ef8c64a680f3c08892704689a66023f2f37589cbd40b3ffd96b6bb6f1e6`. The q24 CSV SHA-256 is `fb05eec071f78fc7a1863769ff7393432c26b379272f3fce5600e9c375240465`.
