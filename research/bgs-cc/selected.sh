#!/bin/sh
set -eu
cd "$(dirname "$0")"
out="${1:-../../results/bgs-cc-selected-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$out"
if test -e "$out/selected.jsonl"; then
    echo "Choose a new directory" >&2
    exit 1
fi
export CARGO_TARGET_DIR="$PWD/target"
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --release --locked > "$out/selected-tests.txt"
cargo build --release --locked --bin selected
bin=target/release/selected
"$bin" smoke > "$out/selected-smoke.jsonl"
python3 -B check.py "$out/selected-smoke.jsonl" > "$out/selected-smoke.txt"
shasum -a 256 Cargo.toml Cargo.lock src/*.rs src/bin/selected.rs selected.sh check.py screen.py model.py "$bin" > "$out/selected-input.sha256"
date -u > "$out/selected-host.txt"
uptime >> "$out/selected-host.txt" || true
"$bin" bench > "$out/selected.jsonl"
date -u >> "$out/selected-host.txt"
uptime >> "$out/selected-host.txt" || true
shasum -a 256 -c "$out/selected-input.sha256"
python3 -B check.py "$out/selected.jsonl" > "$out/selected-check.txt"
tail -n 1 "$out/selected-check.txt"
echo "$out"
