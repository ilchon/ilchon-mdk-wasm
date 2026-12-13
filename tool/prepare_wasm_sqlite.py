"""Build the pinned browser SQLite without the file URI lock opt-out."""

import hashlib
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile


def prepare():
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--format-version", "1",
        "--filter-platform", "wasm32-unknown-unknown",
    ]))
    package, = [p for p in metadata["packages"] if p["name"] == "sqlite-wasm-rs"]
    if package["version"] != "0.5.5" or not package["source"].startswith("registry+"):
        raise SystemExit("Review the SQLite build policy before changing the dependency")
    source = Path(package["manifest_path"]).parent
    archive = source.parents[2] / "cache" / source.parent.name / (source.name + ".crate")
    if hashlib.sha256(archive.read_bytes()).hexdigest() != (
        "dc3efc0da82635d7e1ced0053bbbfa8c7ab9645d0bf36ceb4f7127bb85315d75"
    ):
        raise SystemExit("Unexpected SQLite source archive")
    # Keep the registry and native builds untouched. The browser uses private
    # file names and never needs URI parameters to disable VFS locking.
    with tempfile.TemporaryDirectory(dir="build") as tmp:
        with tarfile.open(archive) as crate:
            crate.extractall(tmp, filter="data")
        root = Path(tmp) / source.name
        sqlite = root / "sqlite3/sqlite3.c"
        old = b'pPager->noLock = sqlite3_uri_boolean(pPager->zFilename, "nolock", 0);'
        data = sqlite.read_bytes()
        if data.count(old) != 1:
            raise SystemExit("Unexpected SQLite pager implementation")
        sqlite.write_bytes(data.replace(old, b"pPager->noLock = 0;"))
        dest = Path("build") / source.name
        if not dest.exists():
            root.rename(dest)
        else:
            def files(tree):
                return {p.relative_to(tree): hashlib.sha256(p.read_bytes()).digest()
                        for p in tree.rglob("*") if p.is_file()}
            if files(root) != files(dest):
                raise SystemExit("Stale SQLite build inputs. Start in a clean checkout.")
    print("paths = [" + json.dumps(str(dest.resolve())) + "]")


if __name__ == "__main__":
    prepare()
