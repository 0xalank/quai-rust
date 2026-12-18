#!/bin/sh
set -eu
cd "$(dirname "$0")"
out="$1"
export CARGO_TARGET_DIR="$PWD/target"
node ledger_examples.cjs "$out/compact.jsonl" > "$out/ledger-input.json"
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release --bin compact > "$out/ledger-tests.txt"
COMPACT_RUN="$out" cargo test --locked --release --bin compact ledger::seed_only_rebuild -- --ignored --exact --nocapture > "$out/restore.txt" 2>&1
grep -q '1 passed' "$out/restore.txt"
python3 -B compact_check.py "$out/ledger.jsonl" > "$out/ledger-check.txt"
cat "$out/restore.txt" "$out/ledger-check.txt"
shasum -a 256 ledger_check.sh ledger_examples.cjs src/bin/compact.rs src/compact_ledger.rs "$out/ledger-input.json" "$out/ledger.jsonl" > "$out/ledger.sha256"
