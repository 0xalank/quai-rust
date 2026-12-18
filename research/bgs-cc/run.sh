#!/bin/sh
set -eu
cd "$(dirname "$0")"
out="${1:-../../results/bgs-cc-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$out"
if test -e "$out/raw.csv" || test -e "$out/vectors.jsonl"; then
    echo "Choose an empty output directory" >&2
    exit 1
fi
bin=target/release/quai-bgs-lab
export CARGO_TARGET_DIR="$PWD/target"
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release > "$out/tests.txt"
cargo build --locked --release
"$bin" smoke > "$out/smoke.jsonl"
python3 -B check.py "$out/smoke.jsonl" > "$out/smoke.txt"
{
  date -u
  uname -smr
  rustc -Vv
  cargo -V
  python3 -V
  if test "$(uname)" = Darwin; then
    sw_vers
    sysctl machdep.cpu.brand_string hw.ncpu hw.memsize 2>/dev/null || true
  fi
  uptime || true
} > "$out/host.txt"
shasum -a 256 Cargo.toml Cargo.lock src/*.rs src/bin/*.rs check.py model.py summarize.py groups.py run.sh "$bin" target/release/group > "$out/input.sha256"
"$bin" bench "$out" 2> "$out/timing.txt"
target/release/group > "$out/groups-raw.csv"
date -u >> "$out/host.txt"
uptime >> "$out/host.txt" || true
shasum -a 256 -c "$out/input.sha256"
python3 -B check.py "$out/vectors.jsonl" > "$out/check.txt"
tail -n 1 "$out/check.txt"
python3 -B summarize.py "$out"
python3 -B model.py "$out/vectors.jsonl" > "$out/model.csv"
python3 -B groups.py "$out"
shasum -a 256 "$out"/*.csv "$out"/vectors.jsonl > "$out/output.sha256"
echo "$out"
