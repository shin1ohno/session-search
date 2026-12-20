"""auth type header_command, driven through the real CLI (both implementations).

The synthetic value reaches the helper through its environment, so finding it in
any file under HOME means the client wrote it there.
"""
from __future__ import annotations

import os
import sys
import unittest

from pathlib import Path
from contract.harness import SID, SID2, FakeServer, ClientCase, assistant, user

SECRET = "v1.1799999999.c3ludGhldGljLW5vdC1yZWFs"  # synthetic
HEADER = "x-work-host-token"
RUST = os.environ.get("CCS_RUST_CLIENT") == "1"  # CI also sets CCS_UNDER_TEST to the Python client
PRINT = "print(json.dumps({'X-Work-Host-Token': os.environ['CCS_TEST_SECRET'] + '-%d' % run}))"


def header(request, name=HEADER):
    return [v for k, v in request["headers"].items() if k.lower() == name]


def ok(req):
    if req["path"].endswith("/ingest"):
        seg = req["body"]["segment"]
        return 200, {"session_key": "sk_test", "indexed": len(seg["lines"]), "next_offset": seg["end_offset"],
                     "archive": "written"}, {}
    return 200, {"stored": True}, {}


class HeaderCommandCase(ClientCase):
    def server(self, handler=ok):
        srv = FakeServer(handler)
        self.addCleanup(srv.close)
        return srv

    def helper(self, body=PRINT):
        self.calls = Path(self.tmp) / "calls"
        path = Path(self.tmp) / "helper"
        path.write_text("#!%s\nimport json, os, sys\nwith open(%r, 'a') as f:\n    f.write('run\\n')\n"
                        "run = len(open(%r).readlines())\n%s\n" % (sys.executable, str(self.calls), str(self.calls), body))
        path.chmod(0o755)
        return str(path)

    def runs(self):
        return len(self.calls.read_text().splitlines()) if self.calls.exists() else 0

    def setup_auth(self, srv, command, **extra):
        auth = dict({"type": "header_command", "command": command}, **extra)
        self.write_config(srv.base + "/memory/sessions/v1", auth)
        self.env["CCS_TEST_SECRET"] = SECRET

    def assert_not_disclosed(self, result):
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        for root, _, names in os.walk(self.tmp):
            for name in names:
                path = Path(root) / name
                if path.is_file() and not path.is_symlink():
                    self.assertNotIn(SECRET.encode(), path.read_bytes(), str(path))

    def test_the_header_goes_on_the_request_and_nowhere_else(self):
        srv = self.server()
        self.setup_auth(srv, self.helper())
        result = self.good("status")
        (request,) = srv.of("/status")
        self.assertEqual(header(request), [SECRET + "-1"])
        self.assertEqual(header(request, "authorization"), [])
        self.assertEqual(self.runs(), 1)
        self.assert_not_disclosed(result)

    def test_args_reach_the_command_without_a_shell(self):
        srv = self.server()
        command = self.helper("print(json.dumps({'X-Args': ' '.join(sys.argv[1:])}))")
        self.setup_auth(srv, command, args=["--aud", "$HOME;x"])
        self.good("status")
        self.assertEqual(header(srv.of("/status")[0], "x-args"), ["--aud $HOME;x"])

    def test_one_run_covers_every_request_of_a_process(self):
        srv = self.server()
        self.setup_auth(srv, self.helper())
        self.transcript([user("one"), assistant("ok")], sid=SID)
        self.transcript([user("two"), assistant("ok")], sid=SID2)
        self.assertEqual(self.ingest("sweep"), 0, self.last_ingest.stderr)
        requests = srv.of("/ingest")
        self.assertGreaterEqual(len(requests), 2)
        self.assertEqual({tuple(header(r)) for r in requests}, {(SECRET + "-1",)})
        self.assertEqual(self.runs(), 1)
        self.assert_not_disclosed(self.last_ingest)

    def test_a_401_reruns_the_command_once_and_sends_the_new_value(self):
        def handler(req):
            return (401, {"error": "unauthenticated"}, {}) if len(srv.requests) == 1 else (200, {}, {})
        srv = self.server(handler)
        self.setup_auth(srv, self.helper())
        result = self.good("status")
        self.assertEqual([header(r) for r in srv.requests], [[SECRET + "-1"], [SECRET + "-2"]])
        self.assertEqual(self.runs(), 2)
        self.assert_not_disclosed(result)

    def test_a_persistent_401_stops_after_one_rerun(self):
        srv = self.server(lambda req: (401, {}, {}))
        self.setup_auth(srv, self.helper())
        self.run_ccs("status")
        self.assertEqual((len(srv.requests), self.runs()), (2, 2))

    def test_no_proxy_setting_is_needed_to_keep_the_header_off_a_proxy(self):
        proxy = self.server()
        srv = self.server()
        self.setup_auth(srv, self.helper())
        env = {"http_proxy": proxy.base, "HTTP_PROXY": proxy.base, "no_proxy": "", "NO_PROXY": ""}
        self.good("status", env=env)
        self.assertEqual(proxy.requests, [])
        self.assertEqual(len(srv.of("/status")), 1)

    def refused(self, body, phrase):
        srv = self.server()
        self.setup_auth(srv, self.helper(body))
        result = self.run_ccs("status")
        self.assertGreaterEqual(self.runs(), 1, "the helper itself has to run")
        self.assertIn(phrase, result.stdout + result.stderr)
        self.assertIn("nothing sent", result.stdout + result.stderr)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(srv.requests, [])
        self.assert_not_disclosed(result)

    def test_failures_send_nothing_and_never_show_the_value(self):
        value = "os.environ['CCS_TEST_SECRET']"
        cases = [
            (PRINT + "\nsys.exit(3)", "header_command exited 3"),
            ("print('X: ' + %s)" % value, "did not print a JSON object"),
            ("print(json.dumps([%s]))" % value, "did not print a non-empty JSON object"),
            ("print('{}')", "did not print a non-empty JSON object"),
            ("print(json.dumps({'Host': %s}))" % value, "may not set Host"),
            ("print(json.dumps({'X Bad': %s}))" % value, "invalid header name"),
            ("print(json.dumps({'X-Trail\\n': %s}))" % value, "invalid header name"),
            ("print(json.dumps({'X-A': %s + '\\r\\nX-B: 1'}))" % value, "is not a one-line string"),
            ("print(json.dumps({'X-A': 7}))", "is not a one-line string"),
        ]
        for body, phrase in cases:
            with self.subTest(phrase=phrase, body=body):
                if self.calls_path().exists():
                    self.calls_path().unlink()
                self.refused(body, phrase)

    def calls_path(self):
        return Path(self.tmp) / "calls"

    @unittest.skipUnless(RUST, "Rust refuses more than Python does")
    def test_rust_refuses_non_ascii_values_and_oversized_output(self):
        for body, phrase in [
                ("print(json.dumps({'X-A': os.environ['CCS_TEST_SECRET'] + '\\u00e9'}))", "is not a one-line string"),
                ("sys.stdout.write('x' * 200000)", "printed too much output")]:
            with self.subTest(phrase=phrase):
                if self.calls_path().exists():
                    self.calls_path().unlink()
                self.refused(body, phrase)

    def test_ingest_logs_why_authentication_failed(self):
        srv = self.server()
        self.setup_auth(srv, self.helper("sys.exit(3)"))
        self.transcript([user("one"), assistant("ok")])
        self.assertNotEqual(self.ingest("sweep"), 0)
        self.assertIn("ERROR ingest: auth: header_command exited 3; nothing sent", self.log_path.read_text())
        self.assertEqual(srv.requests, [])

    def test_config_errors(self):
        srv = self.server()
        for extra, phrase in [
                ({"command": ""}, "config: `auth.command` is missing"),
                ({"command": "relative/helper"}, "config: `auth.command` must be an absolute path or start with ~/"),
                ({"command": "/x", "args": None}, "config: `auth.args` must be a list of strings"),
                ({"command": "/x", "args": [1]}, "config: `auth.args` must be a list of strings")]:
            with self.subTest(extra=extra):
                self.write_config(srv.base, dict({"type": "header_command"}, **extra))
                result = self.run_ccs("status")
                self.assertIn(phrase, result.stdout + result.stderr)
        self.assertEqual(srv.requests, [])


if __name__ == "__main__":
    unittest.main()
