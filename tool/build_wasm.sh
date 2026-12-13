#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
variant=release
features=()
case "${1:---release}" in
  --release) ;;
  --conformance) variant=conformance; features=(--features conformance) ;;
  *) exit 2 ;;
esac
test "$(wasm-bindgen --version)" = 'wasm-bindgen 0.2.118'
bash tool/prepare_mdk.sh
bash tool/check_seam.sh
# Embedded source locations must remain portable in public artifacts.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${HOME}=source"
export CFLAGS_wasm32_unknown_unknown="${CFLAGS_wasm32_unknown_unknown:-} -ffile-prefix-map=${HOME}=source"
sqlite_config=$(python3 tool/prepare_wasm_sqlite.py)
cargo build --config "$sqlite_config" --locked --release --target wasm32-unknown-unknown "${features[@]}"
python3 - "$variant" <<'PY'
from pathlib import Path
import shutil
import sys
path = Path('dist') / sys.argv[1]
if path.exists():
    shutil.rmtree(path)
path.mkdir(parents=True)
PY
wasm-bindgen --target web --out-dir "dist/$variant" --out-name ilchon_mdk_wasm target/wasm32-unknown-unknown/release/ilchon_mdk_wasm.wasm
sha256sum "dist/$variant/ilchon_mdk_wasm_bg.wasm" "dist/$variant/ilchon_mdk_wasm.js" > "dist/$variant/SHA256SUMS"
node tool/dist_info.mjs "$variant"
sha=$(sha256sum "dist/$variant/ilchon_mdk_wasm_bg.wasm")
printf 'FACADE %s 0.1.0 %s\n' "$variant" "${sha%% *}"
