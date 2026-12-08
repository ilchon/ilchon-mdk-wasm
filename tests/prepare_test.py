import os
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
PIN = "4df811aea99269b437a6023be9446a5141e93cbe"


class PrepareTest(unittest.TestCase):
    def test_prepare_pinned_patches_and_repeat(self):
        self.assertIn(f'commit = "{PIN}"', (ROOT / "mdk.pin").read_text())
        for _ in range(2):
            subprocess.run(["bash", "tool/prepare_mdk.sh"], cwd=ROOT, check=True)
        actual = subprocess.check_output(
            ["git", "-C", "build/mdk", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
        self.assertEqual(actual, PIN)
        subprocess.run(
            ["git", "-C", "build/mdk", "diff", "--check"], cwd=ROOT, check=True
        )
        self.assertIn("open_wasm_vfs", (ROOT / "build/mdk/crates/storage-sqlite/src/protocol/handle.rs").read_text())


if __name__ == "__main__":
    unittest.main()
