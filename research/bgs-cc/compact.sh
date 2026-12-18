#!/bin/sh
set -eu
cd "$(dirname "$0")"
out="${1:-../../results/bgs-compact-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$out"
test ! -e "$out/compact.csv" && test ! -e "$out/compact.jsonl" || exit 1
export CARGO_TARGET_DIR="$PWD/target"
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release > "$out/tests.txt"
cargo build --locked --release --bin compact
bin=target/release/compact
"$bin" smoke > "$out/smoke.jsonl"
python3 -B compact_check.py "$out/smoke.jsonl" > "$out/smoke.txt"
shasum -a 256 Cargo.toml Cargo.lock src/profile.rs src/hash.rs src/bottom.rs src/wrapper.rs src/bin/compact.rs compact.sh compact_check.py check.py "$bin" > "$out/input.sha256"
{ date -u; uname -smr; rustc -Vv; python3 -V; uptime || true; } > "$out/host.txt"
"$bin" bench "$out" 2> "$out/timing.txt"
{ date -u; uptime || true; } >> "$out/host.txt"
shasum -a 256 -c "$out/input.sha256"
python3 -B compact_check.py "$out/compact.jsonl" > "$out/check.txt"
cat "$out/check.txt"
python3 -B compact_summary.py "$out"
shasum -a 256 compact_summary.py "$out/compact.csv" "$out/compact.jsonl" "$out/summary.csv" > "$out/output.sha256"
echo "$out"
