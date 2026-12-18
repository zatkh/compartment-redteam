import argparse
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("mcp_server", Path(__file__).resolve().parents[1] / "scripts" / "mcp_server.py")
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)


class McpSecurityTests(unittest.TestCase):
    def invoke(self, name, args, write=False):
        with patch.object(server, "WRITE", write), patch.object(server.subprocess, "run", return_value=SimpleNamespace(stdout="mock", stderr="", returncode=0)) as runner:
            result = server.call(name, args)
            return result, runner.call_args

    def test_write_disabled(self):
        for name, args in [("kb_variants", {"interface": "virtio-fs", "write": True}),
                           ("kb_promote", {"file": "candidate.yaml", "layer": "vmm"}),
                           ("kb_reject", {"file": "candidate.yaml", "reason": "duplicate"})]:
            result, invocation = self.invoke(name, args)
            self.assertTrue(result[1])
            self.assertIsNone(invocation)

    def test_undeclared_abbreviations_never_reach_subprocess(self):
        for alias in ("w", "wr", "wri", "writ"):
            with self.subTest(alias=alias), patch.object(server.subprocess, "run") as runner:
                with self.assertRaisesRegex(ValueError, "undeclared"):
                    server.call("kb_variants", {"interface": "virtio-fs", alias: True})
                runner.assert_not_called()

    def test_option_like_positional_is_data(self):
        _, invocation = self.invoke("kb_variants", {"id": "--write", "interface": "virtio-fs"})
        parser = argparse.ArgumentParser()
        parser.add_argument("command")
        parser.add_argument("id", nargs="?")
        parser.add_argument("--write", action="store_true")
        parser.add_argument("--interface")
        parsed = parser.parse_args(invocation.args[0][len(server.KBQ):])
        self.assertFalse(parsed.write)
        self.assertEqual(parsed.id, "--write")
        self.assertEqual(parsed.interface, "virtio-fs")

    def test_option_value_is_bound_to_its_flag(self):
        _, invocation = self.invoke("kb_variants", {"interface": "--write"})
        self.assertIn("--interface=--write", invocation.args[0])
        self.assertNotIn("--write", invocation.args[0])

    def test_types_enums_required_and_limits_are_enforced(self):
        samples = [("kb_search", {}), ("kb_search", {"query": "x", "limit": True}),
                   ("kb_search", {"query": "x", "limit": -1}), ("kb_search", {"query": "x", "limit": 1001}),
                   ("kb_list", {"type": "unknown"}), ("kb_variants", {"write": "false"}),
                   ("kb_show", {"id": ""}), ("kb_show", []),
                   ("kb_promote", {"file": "x", "layer": "vmm", "confidence": float("nan")})]
        for name, args in samples:
            with self.subTest(name=name, args=args), patch.object(server.subprocess, "run") as runner:
                with self.assertRaises(ValueError):
                    server.call(name, args)
                runner.assert_not_called()

    def test_explicit_write_requires_enabled_server_and_preserves_input(self):
        args = {"interface": "virtio-fs", "write": True}
        result, invocation = self.invoke("kb_variants", args, write=True)
        self.assertFalse(result[1])
        self.assertIn("--write", invocation.args[0])
        self.assertEqual(args, {"interface": "virtio-fs", "write": True})

    def test_zero_confidence_is_not_dropped_as_false(self):
        _, invocation = self.invoke("kb_promote", {"file": "candidate.yaml", "layer": "vmm", "confidence": 0}, write=True)
        self.assertIn("--confidence=0", invocation.args[0])

    def test_compartment_values_cannot_become_options(self):
        _, invocation = self.invoke("compartment_search", {"query": "--type", "type": "--k=999"})
        argv = invocation.args[0][len(server.CKB):]
        self.assertEqual(argv[-2:], ["--", "--type"])
        self.assertIn("--type=--k=999", argv)
        self.assertIn("--json", argv)
        _, invocation = self.invoke("compartment_show", {"id": "--help"})
        self.assertEqual(invocation.args[0][len(server.CKB):], ["show", "--", "--help"])

    def test_compartment_score_keeps_zero_and_rejects_bad_input(self):
        args = {"arc": "C", "cls": "A1", "ch": "G", "ol": "C", "f": 3, "dir": "DEP", "cd": 0, "cx": 0}
        _, invocation = self.invoke("compartment_score", args)
        self.assertIn("--cd=0", invocation.args[0])
        self.assertIn("--cx=0", invocation.args[0])
        for bad in [{**args, "c": "x"}, {**args, "cd": -1}, {**args, "f": 0}, {k: v for k, v in args.items() if k != "dir"}]:
            with self.subTest(args=bad), patch.object(server.subprocess, "run") as runner:
                with self.assertRaises(ValueError):
                    server.call("compartment_score", bad)
                runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()