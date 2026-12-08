#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if rg -n -w -f tool/seam_names.txt src --glob '*.rs' --glob '!seam.rs'; then
  exit 1
fi
if rg -n 'openmls::|cgka_engine::|storage_sqlite::|transport_nostr_peeler::' src --glob '*.rs' --glob '!seam.rs'; then
  exit 1
fi
tree=$(cargo tree --locked --target wasm32-unknown-unknown --edges normal --prefix none)
if printf '%s\n' "$tree" | rg '^(marmot-session|transport-nostr-adapter|nostr-sdk|nostr-relay-pool|transport-nostr) '; then
  exit 1
fi
bash tool/check_no_secret_arg.sh
echo 'SEAM PASS'
