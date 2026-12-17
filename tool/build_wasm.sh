#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
variant=release
dist_root=${MDK_DIST_ROOT:-dist}
features=(--features browser-session)
case "${1:---release}" in
  --release) ;;
  --conformance) variant=conformance; features=(--features browser-session,conformance) ;;
  *) exit 2 ;;
esac
test "$(wasm-bindgen --version)" = 'wasm-bindgen 0.2.118'
# SQLite embeds the C compiler version in the Wasm data section.
if [[ -z ${CC_wasm32_unknown_unknown:-} ]] && command -v clang-18 >/dev/null; then
  export CC_wasm32_unknown_unknown=clang-18
fi
bash tool/prepare_mdk.sh
bash tool/check_seam.sh --source-only
# Embedded source locations must remain portable in public artifacts.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${HOME}=source"
export CFLAGS_wasm32_unknown_unknown="${CFLAGS_wasm32_unknown_unknown:-} -ffile-prefix-map=${HOME}=source"
sqlite_config=$(python3 tool/prepare_wasm_sqlite.py)
cargo build --config "$sqlite_config" --locked --release --target wasm32-unknown-unknown "${features[@]}"
artifact_dir="$dist_root/$variant"
python3 - "$artifact_dir" <<'PY'
from pathlib import Path
import shutil
import sys
path = Path(sys.argv[1])
if path.exists():
    shutil.rmtree(path)
path.mkdir(parents=True)
PY
wasm-bindgen --target web --out-dir "$artifact_dir" --out-name ilchon_mdk_wasm "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/ilchon_mdk_wasm.wasm"
sha256sum "$artifact_dir/ilchon_mdk_wasm_bg.wasm" "$artifact_dir/ilchon_mdk_wasm.js" > "$artifact_dir/SHA256SUMS"
node tool/dist_info.mjs "$variant" "$artifact_dir"
sha=$(sha256sum "$artifact_dir/ilchon_mdk_wasm_bg.wasm")
printf 'FACADE %s 0.1.0 %s\n' "$variant" "${sha%% *}"
