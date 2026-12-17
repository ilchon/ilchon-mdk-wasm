#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if rg -n -w -f tool/seam_names.txt src --glob '*.rs' --glob '!seam.rs' --glob '!session_browser.rs'; then
  exit 1
fi
if rg -n 'openmls::|cgka_engine::|storage_sqlite::' src --glob '*.rs' --glob '!seam.rs'; then
  exit 1
fi
if rg -n 'transport_nostr_peeler::' src --glob '*.rs' --glob '!seam.rs' --glob '!session_browser.rs'; then
  exit 1
fi
tree=$(cargo tree --locked --target wasm32-unknown-unknown --edges normal --prefix none)
if printf '%s\n' "$tree" | rg '^(marmot-session|transport-nostr-adapter|nostr-sdk|nostr-relay-pool|transport-nostr) '; then
  exit 1
fi
browser_tree=$(cargo tree --locked --features browser-session --target wasm32-unknown-unknown --edges normal --prefix none)
if ! printf '%s\n' "$browser_tree" | rg '^marmot-session v0\.17\.0 ' >/dev/null; then
  exit 1
fi
if printf '%s\n' "$browser_tree" | rg '^(transport-nostr-adapter|nostr-sdk|nostr-relay-pool|transport-nostr) '; then
  exit 1
fi
bash tool/check_no_secret_arg.sh
# build_wasm checks the source boundary before producing its artifacts.
if [[ ${1:-} != --source-only ]]; then
  if [[ -z ${MDK_FACADE_DIST:-} ]]; then
    bash tool/build_wasm.sh --conformance
    export MDK_FACADE_DIST="${MDK_DIST_ROOT:-dist}/conformance"
  fi
  if [[ -z ${MDK_TEST_SIGNER:-} ]]; then
    cargo build --locked -j 2 --example test_signer
    export MDK_TEST_SIGNER="${CARGO_TARGET_DIR:-target}/debug/examples/test_signer"
  fi
  node tests/storage_relief.mjs
  node tests/reclaim_image.mjs
fi
echo 'SEAM PASS'
