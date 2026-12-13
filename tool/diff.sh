#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# == 2 && ( $1 == --scenario || $1 == --browser ) ]]; then
  scenario=$2
elif [[ $# -le 1 ]]; then
  scenario=${1:-DIFF-02}
else
  printf 'usage: bash tool/diff.sh [--scenario|--browser] DIFF-01|DIFF-02|DIFF-03|DIFF-05|DIFF-07\n' >&2
  exit 64
fi
umask 077
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$PWD/target"}
case "$scenario" in
  DIFF-01|DIFF-02|DIFF-03|DIFF-05|DIFF-07) ;;
  *) printf 'unsupported comparison scenario: %s\n' "$scenario" >&2; exit 64 ;;
esac
if [[ "$scenario" != DIFF-02 || ${1:-} == --browser ]]; then
    export MDK_DIFF_NATIVE=${MDK_DIFF_NATIVE:-"$CARGO_TARGET_DIR/debug/diff-native"}
    export MDK_TEST_SIGNER=${MDK_TEST_SIGNER:-"$CARGO_TARGET_DIR/debug/examples/test_signer"}
    export MDK_CONFORMANCE_DIST=${MDK_CONFORMANCE_DIST:-"$PWD/dist/conformance"}
    exec node tests/browser_session/diff.mjs "$scenario" "${MDK_DIFF_EVIDENCE:-build/diff/$scenario}"
fi
mkdir -p build/diff
cargo run --manifest-path diff-native/Cargo.toml --locked --quiet -p diff-native -- --scenario "$scenario" --out build/diff/native.jsonl
cargo run --manifest-path diff-native/Cargo.toml --locked --quiet -p diff-native -- --scenario "$scenario" --facade --out build/diff/facade.jsonl
diff -u build/diff/native.jsonl build/diff/facade.jsonl
printf '%s PASS\n' "$scenario"
