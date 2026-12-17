#!/usr/bin/env python3
"""Apply the browser clock substitutions to the pinned marmot-session source."""

import re
import sys
from pathlib import Path


def replace_once(text, old, new, path):
    count = text.count(old)
    if count == 1:
        return text.replace(old, new)
    raise SystemExit(f"unexpected clock input in {path.name}: {count} matches")


def main():
    root = Path(sys.argv[1]) / "crates/marmot-session"
    paths = {
        "cargo": root / "Cargo.toml",
        "runtime": root / "src/runtime.rs",
        "session": root / "src/session.rs",
        "time": root / "src/time.rs",
    }
    text = {name: path.read_text() for name, path in paths.items()}
    text["cargo"] = replace_once(
        text["cargo"], "tracing.workspace = true\n",
        "tracing.workspace = true\n"
        "# std clocks panic on wasm32-unknown-unknown; web-time is std on native.\n"
        "web-time.workspace = true\n", paths["cargo"],
    )
    text["runtime"] = replace_once(
        text["runtime"], "use std::time::{Duration, Instant};",
        "use std::time::Duration;\nuse web_time::Instant;", paths["runtime"],
    )
    if text["session"].count("std::time::Instant::now()") != 3:
        raise SystemExit("unexpected session clock call sites")
    text["session"] = text["session"].replace(
        "std::time::Instant::now()", "web_time::Instant::now()",
    )
    text["time"] = replace_once(
        text["time"], "use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};",
        "use std::time::Duration;\nuse web_time::{Instant, SystemTime, UNIX_EPOCH};", paths["time"],
    )
    sources = paths["session"].parent.rglob("*.rs")
    for path in sources:
        data = text.get(path.stem)
        if data is None:
            data = path.read_text()
        if re.search(r"std::time::(?:\{[^}]*\b(?:Instant|SystemTime)\b[^}]*\}|(?:Instant|SystemTime)\b)", data):
            raise SystemExit(f"unsupported standard clock in {path.name}")
    for name, path in paths.items():
        path.write_text(text[name])


if __name__ == "__main__":
    main()
