from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class SeamTest(unittest.TestCase):
    def test_reject_unofficial_path_outside_seam(self):
        path = ROOT / "src/seam_probe.rs"
        try:
            path.write_text("use openmls::group::ProcessedWelcome;\n")
            result = subprocess.run(["bash", "tool/check_seam.sh"], cwd=ROOT, capture_output=True)
            self.assertEqual(result.returncode, 1, result.stderr.decode())
        finally:
            path.unlink(missing_ok=True)
        subprocess.run(["bash", "tool/check_seam.sh"], cwd=ROOT, check=True)


if __name__ == "__main__":
    unittest.main()
