import copy
from contextlib import redirect_stdout, redirect_stderr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from compartment_redteam.__main__ import main
from compartment_redteam.config import validate_team_config
from compartment_redteam.teams import compare_runs, plan_team, read_json, request_model, run_team


def config():
    return {
        "schema_version": 1,
        "models": {
            "local": {"model": "qwen-coder", "family": "qwen", "endpoint": "http://127.0.0.1:11434/v1/chat/completions"},
            "critic": {"model": "deepseek", "family": "deepseek", "endpoint": "http://localhost:8000/v1/chat/completions"},
        },
        "groups": {"solo": {"code-analysis": ["local"]}, "court": {"code-analysis": ["local"], "refutation": ["critic"]}},
        "jobs": {"audit": {"target": "fixture", "mode": "source", "group": "solo", "workflow": "independent-review-v1",
                           "files": [{"path": "source.rs", "lines": [2, 4]}], "focus": "Review identity binding",
                           "max_output_tokens": 1000, "timeout_seconds": 10}},
    }


class ConfigTests(unittest.TestCase):
    def test_keyless_loopback_and_existing_remote_schema(self):
        value = config()
        self.assertIsNone(validate_team_config(value, "audit")["members"][0]["api_key_env"])
        value["models"]["local"].update(endpoint="https://provider.invalid/v1/chat/completions", api_key_env="HF_TOKEN")
        self.assertEqual(validate_team_config(value, "audit")["members"][0]["api_key_env"], "HF_TOKEN")
        del value["models"]["local"]["api_key_env"]
        with self.assertRaisesRegex(ValueError, "Remote endpoints require"):
            validate_team_config(value, "audit")

    def test_unsafe_endpoints_paths_and_limits(self):
        for destination in ("http://remote.invalid/v1", "https://user:pass@remote.invalid/v1", "http://localhost:8000/v1?key=x", "http://localhost\n:8000/v1"):
            with self.subTest(destination=destination), self.assertRaises(ValueError):
                value = config()
                value["models"]["local"]["endpoint"] = destination
                validate_team_config(value, "audit")
        for path in ("../outside", ".env", ".git/config", "GIT~1/config", "a\\b.rs", "cert.pem", "vendor/x", "C:/x"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                value = config()
                value["jobs"]["audit"]["files"] = [path]
                validate_team_config(value, "audit")
        for key, invalid in (("max_output_tokens", True), ("timeout_seconds", 301), ("mode", "lab"), ("budget_usd", 5)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                value = config()
                value["jobs"]["audit"][key] = invalid
                validate_team_config(value, "audit")

    def test_independent_refuters_inheritance_cells_and_attempts(self):
        value = config()
        value["jobs"]["court"] = {"extends": "audit", "group": "court", "workflow": "hunt-refute-v1"}
        self.assertEqual(len(validate_team_config(value, "court")["members"]), 2)
        bad = copy.deepcopy(value)
        bad["models"]["critic"]["family"] = "qwen"
        with self.assertRaisesRegex(ValueError, "Refuters"):
            validate_team_config(bad, "court")
        value["groups"]["repeat"] = {"logic-analysis": [{"model": "critic", "attempts": 2}]}
        value["jobs"]["cells"] = {"extends": "audit", "groups": ["solo", "repeat"], "workflow": "cell-portfolio-v1"}
        self.assertEqual(len(validate_team_config(value, "cells")["members"]), 3)
        value["jobs"]["nested"] = {"extends": "court"}
        with self.assertRaisesRegex(ValueError, "extend"):
            validate_team_config(value, "nested")


def candidate(line=3):
    return {"title": "Check identity", "file": "source.rs", "line": line, "boundary": "workload->host",
            "attacker_authority": "sandbox workload", "violated_assumption": "identity", "invariant": "Bound identity",
            "hypothesis": "Needs caller evidence", "counterevidence": "No demonstrated failure", "next_check": "Read callers",
            "status": "confirmed"}


def reply(candidates=None, reviews=None):
    output = {"summary": "Partial review", "gaps": ["Callers omitted"]}
    output.update({"reviews": reviews} if reviews is not None else {"candidates": candidates or []})
    return {"model": "resolved-local-model", "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(output)}}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 30}}


class RunnerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.checkout = self.root / "checkout"
        self.checkout.mkdir()
        (self.checkout / "source.rs").write_text("line1\nline2\nfn main() {}\nline4\nsecret_line5\n", encoding="utf-8", newline="\n")
        mock = patch("compartment_redteam.teams.revision", return_value="a" * 40)
        mock.start()
        self.addCleanup(mock.stop)

    def plan(self, value=None):
        return plan_team(self.root, value or config(), "audit", self.checkout)

    def test_exact_approval_frozen_sources_no_keys_and_duplicate_start(self):
        prepared = self.plan()
        calls = []

        def request(destination, body, headers, timeout, maximum):
            calls.append(body)
            self.assertNotIn("Authorization", headers)
            payload = json.loads(body["messages"][1]["content"])
            self.assertEqual(payload["sources"][0]["text"], "2: line2\n3: fn main() {}\n4: line4")
            self.assertNotIn("secret_line5", json.dumps(body))
            return reply([candidate()])

        (self.checkout / "source.rs").write_text("changed after plan", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Approval"):
            run_team(self.root, prepared["runId"], "wrong", request=request, environment={})
        self.assertFalse((Path(prepared["directory"]) / "started.json").exists())
        result = run_team(self.root, prepared["runId"], prepared["hash"], request=request, environment={})
        saved = read_json(result["results"])
        self.assertEqual(saved["candidates"][0]["status"], "unverified")
        self.assertEqual(saved["candidates"][0]["execution_type"], "source-only")
        self.assertEqual(result["status"], "finished")
        with self.assertRaises(FileExistsError):
            run_team(self.root, prepared["runId"], prepared["hash"], request=request, environment={})
        self.assertEqual(len(calls), 1)

    def test_tampering_and_missing_remote_key_never_call(self):
        value = config()
        value["models"]["local"].update(endpoint="https://provider.invalid/v1", api_key_env="REMOTE_API_KEY")
        prepared = self.plan(value)
        with self.assertRaisesRegex(ValueError, "REMOTE_API_KEY"):
            run_team(self.root, prepared["runId"], prepared["hash"], request=lambda *args: self.fail("Network called"), environment={})
        path = Path(prepared["plan"])
        wrapper = read_json(path)
        wrapper["plan"]["job"]["focus"] = "tampered"
        path.write_text(json.dumps(wrapper), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Approval"):
            run_team(self.root, prepared["runId"], prepared["hash"], request=lambda *args: self.fail("Network called"))

    def test_refutation_is_anonymous_and_never_adjudicates(self):
        value = config()
        value["jobs"]["audit"].update(group="court", workflow="hunt-refute-v1")
        prepared = self.plan(value)
        order = []

        def request(destination, body, headers, timeout, maximum):
            order.append(body["model"])
            payload = json.loads(body["messages"][1]["content"])
            if len(order) == 1:
                return reply([candidate()])
            self.assertNotIn("member", payload["candidates"][0])
            self.assertNotIn("family", payload["candidates"][0])
            return reply(reviews=[{"candidate": "c1", "stance": "refuted", "file": "source.rs", "line": 4, "reason": "Check at line 4"}])

        result = run_team(self.root, prepared["runId"], prepared["hash"], request=request, environment={})
        saved = read_json(result["results"])
        self.assertEqual(order, ["qwen-coder", "deepseek"])
        self.assertEqual(saved["reviews"][0]["stance"], "refuted")
        self.assertEqual(saved["candidates"][0]["status"], "unverified")
        empty = self.plan(value)
        calls = []
        result = run_team(self.root, empty["runId"], empty["hash"], request=lambda *args: calls.append(1) or reply(), environment={})
        self.assertEqual(len(calls), 1)
        self.assertEqual(read_json(result["results"])["members"][1]["status"], "skipped")

    def test_invalid_citations_truncation_and_provider_failures_without_retry(self):
        for response in (reply([candidate(5)]), {"choices": [{"finish_reason": "length"}]}, {"secret": "synthetic-provider-error"}):
            with self.subTest(response=response):
                prepared = self.plan()
                calls = []
                result = run_team(self.root, prepared["runId"], prepared["hash"],
                                  request=lambda *args: calls.append(1) or response, environment={})
                self.assertEqual(result["status"], "partial-failure")
                self.assertEqual(len(calls), 1)
                self.assertNotIn("synthetic-provider-error", Path(result["results"]).read_text(encoding="utf-8"))

    def test_source_bounds_binary_and_ranges(self):
        for content in (b"x" * 200_001, b"a\x00b", b"\xff"):
            (self.checkout / "blob.rs").write_bytes(content)
            value = config()
            value["jobs"]["audit"]["files"] = ["blob.rs"]
            with self.assertRaises(ValueError):
                self.plan(value)
        value = config()
        value["jobs"]["audit"]["files"][0]["lines"] = [1, 999]
        with self.assertRaisesRegex(ValueError, "Line range"):
            self.plan(value)

    def test_source_file_symlinks(self):
        try:
            (self.checkout / "linked.rs").symlink_to(self.checkout / "source.rs")
        except OSError:
            self.skipTest("Symlinks require OS permission")
        value = config()
        value["jobs"]["audit"]["files"] = ["linked.rs"]
        with self.assertRaisesRegex(ValueError, "Symlink"):
            self.plan(value)

    def test_directory_links_are_rejected(self):
        destination = self.root / "outside"
        destination.mkdir()
        (destination / "source.rs").write_bytes(b"outside\n")
        linked = self.checkout / "linked"
        if os.name == "nt":
            subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(linked), str(destination)],
                           check=True, capture_output=True)
        else:
            linked.symlink_to(destination, target_is_directory=True)
        self.addCleanup(linked.rmdir if os.name == "nt" else linked.unlink)
        value = config()
        value["jobs"]["audit"]["files"] = ["linked/source.rs"]
        with self.assertRaisesRegex(ValueError, "Symlink or junction"):
            self.plan(value)

    def test_comparison_and_escaped_reports(self):
        first, second = self.plan(), self.plan()
        entry = candidate()
        entry["title"] = "<img src=x>`code`\n# heading"
        result = run_team(self.root, first["runId"], first["hash"], request=lambda *args: reply([entry]), environment={})
        text = Path(result["report"]).read_text(encoding="utf-8")
        self.assertNotIn("<img", text)
        self.assertNotIn("\n# heading", text)
        comparison = compare_runs(self.root, [first["runId"], second["runId"]])
        self.assertTrue(comparison["comparable"])
        self.assertEqual(comparison["runs"][0]["tokens"], {"prompt": 50, "completion": 30})
        self.assertEqual(comparison["runs"][1]["status"], "not-run")
        value = config()
        value["jobs"]["audit"]["files"][0]["lines"] = [1, 4]
        changed = self.plan(value)
        self.assertFalse(compare_runs(self.root, [first["runId"], changed["runId"]])["comparable"])

    def test_powershell_utf8_bom_json(self):
        file = self.root / "powershell.json"
        file.write_text(json.dumps(config()), encoding="utf-8-sig")
        self.assertEqual(validate_team_config(read_json(file), "audit")["target"], "fixture")
        file.write_text('{"invalid": NaN}', encoding="utf-8-sig")
        with self.assertRaisesRegex(ValueError, "Invalid JSON constant"):
            read_json(file)

    def test_crlf_unicode_source_and_relocated_plan(self):
        source_name = "source space \u03bb.rs"
        content = "first\r\nidentity \u03bb\r\nlast\r\n".encode("utf-8")
        (self.checkout / source_name).write_bytes(content)
        value = config()
        value["jobs"]["audit"]["files"] = [{"path": source_name, "lines": [1, 2]}]
        prepared = self.plan(value)
        frozen = read_json(prepared["plan"])["plan"]["files"][0]
        self.assertEqual(frozen["text"], "first\r\nidentity \u03bb\r")
        relocated = self.root / "another host \u03bb"
        relocated.mkdir()
        shutil.copytree(Path(prepared["directory"]).parent, relocated / "reports")
        (self.checkout / source_name).unlink()
        result = run_team(relocated, prepared["runId"], prepared["hash"], request=lambda *args: reply(), environment={})
        self.assertEqual(result["status"], "finished")
        self.assertEqual(read_json(result["results"])["hash"], prepared["hash"])


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        requests = self.requests

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.path, dict(self.headers), body))
                if self.path == "/redirect":
                    self.send_response(307)
                    self.send_header("Location", "/v1/chat/completions")
                    self.end_headers()
                    return
                if self.path == "/error":
                    self.send_response(429)
                    self.end_headers()
                    self.wfile.write(b"synthetic-private-provider-error")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"x" * 1025 if self.path == "/oversize" else json.dumps(reply([candidate()])).encode())

            def log_message(self, format, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.close_server)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def test_http_transport_never_redirects_or_exposes_error_body(self):
        for route, expected in (("redirect", "API HTTP 307"), ("error", "API HTTP 429"), ("oversize", "exceeds limit")):
            with self.subTest(route=route), self.assertRaisesRegex(ValueError, expected):
                request_model(f"{self.url}/{route}", {}, {"Content-Type": "application/json"}, 2, 1024)
        self.assertEqual(len(self.requests), 3)

    def test_python_cli_end_to_end_with_real_git_and_local_http(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checkout = root / "checkout with spaces \u03bb"
            checkout.mkdir()
            for arguments in (["init", "--quiet"], ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                                                    "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + str(root / "no-hooks"),
                                                    "commit", "--allow-empty", "--quiet", "-m", "fixture"]):
                subprocess.run(["git", "-C", str(checkout), *arguments], check=True, capture_output=True)
            (checkout / "source.rs").write_text("one\ntwo\nthree\nfour\n", encoding="utf-8", newline="\n")
            value = config()
            value["models"]["local"]["endpoint"] = self.url + "/v1/chat/completions"
            file = root / "teams.json"
            file.write_text(json.dumps(value), encoding="utf-8")

            def invoke(arguments):
                output = io.StringIO()
                with redirect_stdout(output):
                    code = main(["--root", str(root), "team", *arguments])
                self.assertEqual(code, 0)
                return json.loads(output.getvalue())

            invoke(["validate", str(file), "audit"])
            prepared = invoke(["plan", str(file), "audit", "--checkout", str(checkout)])
            self.assertEqual(len(self.requests), 0)
            result = invoke(["run", prepared["runId"], "--approve", prepared["hash"]])
            self.assertEqual(result["status"], "finished")
            self.assertEqual(len(invoke(["results", prepared["runId"]])["candidates"]), 1)
            self.assertEqual(len(self.requests), 1)
            self.assertNotIn("Authorization", self.requests[0][1])
            with redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--root", str(root), "team", "results", "../outside"]), 1)
            module = subprocess.run([sys.executable, "-m", "compartment_redteam", "--help"], capture_output=True, text=True, check=True)
            self.assertIn("text-only", module.stdout)


if __name__ == "__main__":
    unittest.main()