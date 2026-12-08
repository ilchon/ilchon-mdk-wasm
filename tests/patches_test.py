from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PatchesTest(unittest.TestCase):
    def test_prepared_source_matches_only_allowed_patches(self):
        patches = sorted((ROOT / "patches").glob("000[1-7]*.patch"))
        self.assertEqual(len(patches), 7)
        paths = set()
        for patch in patches:
            for line in patch.read_text().splitlines():
                if line.startswith("+++ b/"):
                    path = line[6:]
                    if patch.name.startswith("0004") and path == "Cargo.toml":
                        continue
                    paths.add(path)
        with tempfile.TemporaryDirectory(prefix="mdk-patches-") as directory:
            expected = Path(directory)
            for path in paths:
                target = expected / path
                target.parent.mkdir(parents=True, exist_ok=True)
                original = subprocess.run(
                    ["git", "-C", str(ROOT / "build/mdk"), "show", f"HEAD:{path}"],
                    capture_output=True,
                )
                if original.returncode == 0:
                    target.write_bytes(original.stdout)
            for patch in patches:
                command = ["git", "apply"]
                if patch.name.startswith("0004"):
                    command.append("--exclude=Cargo.toml")
                subprocess.run(command + [str(patch)], cwd=expected, check=True)
            changed = subprocess.check_output(
                ["git", "-C", str(ROOT / "build/mdk"), "diff", "--name-only"], text=True
            )
            self.assertEqual(set(changed.splitlines()), paths)
            for path in sorted(paths):
                with self.subTest(path=path):
                    self.assertEqual((ROOT / "build/mdk" / path).read_bytes(), (expected / path).read_bytes())


if __name__ == "__main__":
    unittest.main()
