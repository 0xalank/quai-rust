# Quai Compact

**Quai Research · 17 December 2026 · Preprint v1**

[Manuscript](output/pdf/quai-compact.pdf) · [Mathematical proof](section-proof.tex) · [Lean lemmas](proof/Compact.lean) · [Reproduction driver](reproduce.py)

The source checkout stores the rendered paper at `output/pdf/quai-compact.pdf` and the standalone distribution at `output/quai-compact-v1.zip`. The archive places the paper next to this guide.

The theorem is a proposed multi-user EUF-CMA bound in the full-function quantum random oracle model for four Compact suites and the single-tree Tree18 control. It assumes private uniform seeds, fault-free signing, classical signing requests and fixed public suite selection. The benchmark uses public seeds. Do not use these keys, addresses or experimental suites with funds. The proof requires independent review.

## Run from the extracted distribution

Use Python 3.10 or newer without optimization. The numerical work uses the standard library. The optional steps need the tools described below.

```sh
python3 -B reproduce.py
python3 -B reproduce.py --sensitivity
python3 -B reproduce.py --lean
python3 -B reproduce.py --bench fresh-run
```

* The default run checks `SHA256SUMS`, the original source and output hashes, both timing summaries, the matching Compact vectors, the independent Python verification tests, all five integer coverage intervals, the small-graph enumeration and the query-bound table.
* The sensitivity check recomputes the 20 rows of `data/sensitivity.jsonl`. It uses an alternative evaluation of the owner transition and the original local inclusion-exclusion function. Allow several minutes on a laptop.
* The Lean check uses Lean 4.36.0 with Std. With the pinned toolchain installed, run `lean proof/Compact.lean` directly to inspect the theorem dependencies. Lean checks deterministic implications under explicit premises. The quantum state comparison, game transitions, coverage distribution and code correspondence are mathematical arguments in the paper. No proof assistant has verified the entire scheme.
* A fresh benchmark directory must be absent. The Rust run is serial. It needs Cargo, rustfmt, Clippy, a C toolchain, a linker and shasum. The tested Rust version is 1.95.0 on arm64 macOS. The archive includes the locked dependency sources in `vendor/` with original notices, plus `lab/.cargo/config.toml` for offline builds. The driver runs release tests, smoke checks and the benchmark. The separate ledger restore test is ignored and outside this experiment. Measure on an idle machine if comparing latency. The build requires no keys or node access.

To check upstream parameter rows, optionally supply local copies of [q20_sets.csv](https://github.com/BlockstreamResearch/SPHINCS-Parameters/blob/b84af7a921639217e6f5e3368294bca5facd735a/bgs_cc/q20_sets.csv) and [q24_sets.csv](https://github.com/BlockstreamResearch/SPHINCS-Parameters/blob/b84af7a921639217e6f5e3368294bca5facd735a/bgs_cc/q24_sets.csv) at the pinned revision. Both file hashes are checked before parsing. This optional check compares the four Compact rows.

```sh
python3 -B reproduce.py --tables /path/to/q20_sets.csv /path/to/q24_sets.csv
```

## Evidence

Run A uses the original timed source retained as `data/A/timed-compact.rs`. Run B uses the included `lab/src/bin/compact.rs` with a test-only module declaration appended. Both timing runs recorded the same executable digest. The original manifest paths refer to their capture locations. The driver resolves the archived paths and checks the recorded digest as a value. The executable itself is excluded. A separate offline rebuild with a clean Cargo cache had a different executable digest and produced the same signatures. The tests require identical Compact bytes. They do not require identical binaries or latencies.

Each `compact.csv` file has 5,140 timed observations, including the Tree18 control. Each `compact.jsonl` has the same 104 distinct Compact test cases. Both have SHA-256 `0d7c6f39923bc494462c34157d6dccee75c1898e08ff3dd016a71a53b4f4493f`. Tree18 vectors in `data/tree18.jsonl` come from the earlier full control experiment. The Compact timing driver records only timings for that control. Test-vector parameters are trusted local data. Never populate a verifier's suite policy from an untrusted signature.

The SHA-256 of the [Ren and Yu paper](https://opencryptology.org/2026/2502) consulted for the coverage calculation was `1c976ef8c64a680f3c08892704689a66023f2f37589cbd40b3ffd96b6bb6f1e6`. Integer interval endpoints in the archive are authoritative for reproducing the displayed values. Tables of query exponents use rational arithmetic and a conservative upper envelope across suites.

## Build the manuscript

The archive includes both vector figures. Tectonic 0.15.0 was used. It may fetch fonts or TeX packages the first time. Regenerating the figures is optional and requires Python with ReportLab.

```sh
python3 -B figures.py
tectonic main.tex
```

The compiled file is `main.pdf`. The distribution renames this file `quai-compact.pdf`. The archive checksum manifest covers the shipped files. Verify it before regenerating any figures. Changes to the authoring toolchain or creation time can change PDF bytes.

## Source checkout

In the quai-rust repository, run these checks from `papers/compact/` with the original raw runs in `../../results/`. The checkout uses the adjacent research lab and locally cached crates. The distribution stages only the research lab, its locked source dependencies, the paper, checks and selected offline evidence.

```sh
python3 -B reproduce.py --lean --sensitivity
python3 -B figures.py
tectonic --outdir output/pdf main.tex
cp output/pdf/main.pdf output/pdf/quai-compact.pdf
python3 -B assemble.py
```

The research lab carries the repository license in `lab/LICENSE`. Third-party dependencies retain their own licenses. The archive contains no production chain data or private wallet material.
