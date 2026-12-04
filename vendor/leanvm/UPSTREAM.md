# Vendored Upstream: leanEthereum/leanVM

- Upstream repository: `https://github.com/leanEthereum/leanVM`
- Pinned commit: `17cb5cc6bb9af2321cfff3a50ccbeaf612e0113b`
- License: Dual-licensed under Apache License 2.0 (`LICENSE-APACHE`) or MIT License (`LICENSE-MIT`), retained verbatim in this directory.
- Integration: Optional Cargo feature `leanvm-prover` in `crates/quai-node` (disabled by default).
- Local compatibility patch (stable Rust 1.95): replaced unstable `v.isolate_lowest_one()` with `v & v.wrapping_neg()` in `crates/experimental_prover/primitives/src/bit_fold.rs` and `crates/stable_prover/primitives/src/bit_fold.rs`.
- Unneeded documentation, formal proofs, and non-Rust bindings (`formal/`, `bindings/`, `doc/`) were pruned to minimize repository size.
