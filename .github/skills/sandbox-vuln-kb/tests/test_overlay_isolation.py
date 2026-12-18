import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TESTS = Path(__file__).resolve().parent


class OverlayIsolationTests(unittest.TestCase):
    def test_suite_never_writes_into_private_overlay(self):
        with tempfile.TemporaryDirectory() as overlay:
            env = {**os.environ, "SVKB_PRIVATE_DIR": overlay, "SVKB_FOCUS_OWNERS": "Example"}
            result = subprocess.run([sys.executable, str(TESTS / "run_tests.py")], env=env,
                                    capture_output=True, text=True, timeout=1800)
            self.assertEqual(result.returncode, 0, result.stdout[-4000:] + result.stderr[-4000:])
            self.assertEqual(list(Path(overlay).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
