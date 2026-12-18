import importlib.util
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
common = ModuleType("kb_common")
common.ROOT = ROOT
common.DIRS = {}
common.load_yaml = lambda unused: {}
common.today = lambda: "fixture"
SPEC = importlib.util.spec_from_file_location("daily_security_fixture", ROOT / "scripts" / "run_daily.py")
daily = importlib.util.module_from_spec(SPEC)
with patch.dict(sys.modules, {"kb_common": common}):
    SPEC.loader.exec_module(daily)


class DailySecurityTests(unittest.TestCase):
    def test_validation_failure_stops_before_index_or_brief(self):
        with patch.object(sys, "argv", ["run_daily.py", "--skip-ingest"]), patch.object(daily.subprocess, "run", return_value=SimpleNamespace(stdout="invalid records", stderr="", returncode=1)) as runner:
            with self.assertRaises(SystemExit) as failure:
                daily.main()
            self.assertEqual(failure.exception.code, 1)
            self.assertEqual(runner.call_count, 1)
            self.assertIn(str(ROOT / "scripts" / "validate.py"), runner.call_args.args[0])

    def test_ingestion_failure_stops_pipeline(self):
        with patch.object(sys, "argv", ["run_daily.py"]), patch.object(daily.subprocess, "run", return_value=SimpleNamespace(stdout="", stderr="feed command failed", returncode=2)) as runner:
            with self.assertRaises(SystemExit) as failure:
                daily.main()
            self.assertEqual(failure.exception.code, 2)
            self.assertEqual(runner.call_count, 1)


if __name__ == "__main__":
    unittest.main()