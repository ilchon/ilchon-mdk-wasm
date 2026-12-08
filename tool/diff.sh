#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
scenario=${1:-DIFF-02}
export CARGO_TARGET_DIR="$PWD/target"
mkdir -p build/diff
cargo run --manifest-path diff-native/Cargo.toml --locked --quiet -p diff-native -- --scenario "$scenario" --out build/diff/native.jsonl
cargo run --manifest-path diff-native/Cargo.toml --locked --quiet -p diff-native -- --scenario "$scenario" --facade --out build/diff/facade.jsonl
diff -u build/diff/native.jsonl build/diff/facade.jsonl
printf '%s PASS\n' "$scenario"
