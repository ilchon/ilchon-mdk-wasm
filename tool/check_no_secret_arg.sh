#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
from pathlib import Path
import re
source=Path('src/lib.rs').read_text()
for args in re.findall(r'pub fn \w+\s*\((.*?)\)',source,re.S):
    if re.search(r'\b(secret|secret_key|private_key|nsec)\b|Uint8Array|\[u8\]',args):
        raise SystemExit('secret argument rejected')
PY
