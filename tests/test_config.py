import json
import os
import shutil
import sys
import tempfile
import unittest

import support  # noqa: F401 — puts the package on sys.path
from support import FakeServer

from ccs import api, config


def cfg(endpoint, auth):
    return {"endpoint": endpoint, "host_label": "air", "auth": auth,
            "hmac_key_file": "~/.config/session-search/hmac.key"}


TAILNET = {"type": "tailnet"}
CC = {"type": "client_credentials", "token_url": "https://mcp.example/oauth2/token",
      "client_id": "session-search-pro-dev", "secret_file": "~/.config/session-search/client.secret"}


class EndpointScheme(unittest.TestCase):
    def test_https_accepted_for_both_auth_types(self):
        for auth in (TAILNET, CC):
            c = config.Config(cfg("https://mcp.example/memory/sessions/v1/", auth), "x")
            self.assertEqual(c.endpoint, "https://mcp.example/memory/sessions/v1")

    def test_http_loopback_accepted(self):
        c = config.Config(cfg("http://127.0.0.1:8011/memory/sessions/v1", TAILNET), "x")
        self.assertEqual(c.endpoint, "http://127.0.0.1:8011/memory/sessions/v1")

    def test_http_tailnet_name_accepted_only_with_tailnet_auth(self):
        url = "http://sh1-cloud.tailff05.ts.net:8011/memory/sessions/v1"
        self.assertEqual(config.Config(cfg(url, TAILNET), "x").endpoint, url)
        with self.assertRaises(config.ConfigError):
            config.Config(cfg(url, CC), "x")

    def test_http_elsewhere_rejected(self):
        for url in ("http://mcp.example/memory/sessions/v1",
                    "http://ts.net/memory/sessions/v1",
                    "http://evil.ts.net.example.com/memory/sessions/v1",
                    "http://sh1-cloud.ts.netx/memory/sessions/v1"):
            with self.subTest(url=url), self.assertRaises(config.ConfigError):
                config.Config(cfg(url, TAILNET), "x")

    def test_token_url_stays_https_only(self):
        auth = dict(CC, token_url="http://hydra.tailff05.ts.net/oauth2/token")
        with self.assertRaises(config.ConfigError):
            config.Config(cfg("https://mcp.example/memory/sessions/v1", auth), "x")



SECRET_VALUE = "v1.1799999999.c2lnbmF0dXJlLW5vdC1yZWFs"  # synthetic; never a real token


class HeaderCommand(unittest.TestCase):
    """T10: auth type header_command (work-pro's ccs -> the work-store container)."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="ccs-hc-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.calls = os.path.join(self.tmp, "calls")

    def helper(self, body: str) -> str:
        """An executable helper; every run appends one line to self.calls."""
        path = os.path.join(self.tmp, "helper-%d" % len(os.listdir(self.tmp)))
        with open(path, "w") as f:
            f.write("#!%s\nimport sys\nopen(%r, 'a').write('run\\n')\n%s\n" % (sys.executable, self.calls, body))
        os.chmod(path, 0o755)
        return path

    def runs(self) -> int:
        try:
            with open(self.calls) as f:
                return len(f.read().splitlines())
        except FileNotFoundError:
            return 0

    def conf(self, endpoint, command, args=None):
        auth = {"type": "header_command", "command": command}
        if args is not None:
            auth["args"] = args
        return config.Config(cfg(endpoint, auth), "x")

    # --- config -------------------------------------------------------------
    def test_loads_command_and_args(self):
        c = self.conf("http://127.0.0.1:8011/memory/sessions/v1", "~/.local/bin/work-store-mcp-headers", ["--aud", "memory"])
        self.assertEqual(c.auth_type, "header_command")
        self.assertEqual(c.header_command, [os.path.expanduser("~/.local/bin/work-store-mcp-headers"), "--aud", "memory"])
        self.assertEqual(c.endpoint, "http://127.0.0.1:8011/memory/sessions/v1")

    def test_bad_command_or_args_rejected(self):
        for auth in ({"type": "header_command"},
                     {"type": "header_command", "command": ""},
                     {"type": "header_command", "command": "relative/helper"},
                     {"type": "header_command", "command": "/x", "args": "--aud memory"},
                     {"type": "header_command", "command": "/x", "args": [1]}):
            with self.subTest(auth=auth), self.assertRaises(config.ConfigError):
                config.Config(cfg("http://127.0.0.1:8011/memory/sessions/v1", auth), "x")

    def test_plain_http_to_a_tailnet_name_rejected(self):
        with self.assertRaises(config.ConfigError):
            self.conf("http://sh1-cloud.tailff05.ts.net:8011/memory/sessions/v1", "/x")

    def test_other_auth_types_have_no_command(self):
        self.assertIsNone(config.Config(cfg("https://mcp.example/v1", TAILNET), "x").header_command)

    # --- requests -------------------------------------------------------------
    def serve(self, handler=None):
        srv = FakeServer(handler)
        self.addCleanup(srv.close)
        return srv

    def test_headers_from_the_command_go_on_the_request(self):
        srv = self.serve()
        h = self.helper("import json; print(json.dumps({'X-Work-Host-Token': %r}))" % SECRET_VALUE)
        a = api.Api(self.conf(srv.base + "/memory/sessions/v1", h))
        self.assertEqual(a.get("/hosts").status, 200)
        self.assertEqual(a.get("/hosts").status, 200)
        self.assertEqual([r["headers"].get("X-Work-Host-Token") for r in srv.requests], [SECRET_VALUE, SECRET_VALUE])
        self.assertNotIn("Authorization", srv.requests[0]["headers"])
        self.assertEqual(self.runs(), 1, "the headers are cached for the process")

    def test_a_401_reruns_the_command_once(self):
        seen = []
        def handler(req):
            seen.append(req)
            return (401, {"error": "unauthenticated"}, {}) if len(seen) == 1 else (200, {}, {})
        srv = self.serve(handler)
        h = self.helper("import json; print(json.dumps({'X-Work-Host-Token': %r}))" % SECRET_VALUE)
        a = api.Api(self.conf(srv.base + "/v1", h))
        self.assertEqual(a.get("/hosts").status, 200)
        self.assertEqual(self.runs(), 2)

    def test_failures_send_nothing_and_never_show_the_value(self):
        cases = {
            "exit 3": "print('{\"X-Work-Host-Token\": \"%s\"}'); sys.exit(3)" % SECRET_VALUE,
            "not JSON": "print('X-Work-Host-Token: %s')" % SECRET_VALUE,
            "a list": "print('[\"%s\"]')" % SECRET_VALUE,
            "empty object": "print('{}')",
            "reserved header": "print('{\"Host\": \"%s\"}')" % SECRET_VALUE,
            "bad name": "print('{\"X Bad\": \"%s\"}')" % SECRET_VALUE,
            "newline in value": "import json; print(json.dumps({'X-Work-Host-Token': %r + '\\nX-Other: 1'}))" % SECRET_VALUE,
            "non-string value": "print('{\"X-Work-Host-Token\": 7}')",
        }
        for name, body in cases.items():
            with self.subTest(case=name):
                srv = self.serve()
                a = api.Api(self.conf(srv.base + "/v1", self.helper(body)))
                with self.assertRaises(api.AuthError) as cm:
                    a.get("/hosts")
                self.assertEqual(srv.requests, [], "nothing may be sent when the command fails")
                self.assertNotIn(SECRET_VALUE, str(cm.exception))
                self.assertIn("nothing sent", str(cm.exception))

    def test_missing_command_is_an_auth_error(self):
        srv = self.serve()
        a = api.Api(self.conf(srv.base + "/v1", os.path.join(self.tmp, "no-such-helper")))
        with self.assertRaises(api.AuthError):
            a.get("/hosts")
        self.assertEqual(srv.requests, [])


if __name__ == "__main__":
    unittest.main()
