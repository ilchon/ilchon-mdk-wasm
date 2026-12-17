#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
from pathlib import Path
import re
source='\n'.join(Path(path).read_text() for path in ('src/lib.rs', 'src/session_browser.rs'))
for args in re.findall(r'pub (?:async )?fn \w+\s*\((.*?)\)',source,re.S):
    if re.search(r'\b(secret|secret_key|private_key|nsec)\b|Uint8Array|\[u8\]',args):
        raise SystemExit('secret argument rejected')
PY
