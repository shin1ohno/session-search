"""Contract tests for Chief of Staff worker filtering (Python and Rust parity)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys

from contract.harness import ClientCase, FakeServer, user, assistant

TOKEN = "cosfiltertoken"


def _server_rows():
    return [
        {
            "session_key": "sk_p1_cwd",
            "session_id": "10000000-0000-0000-0000-000000000001",
            "host": "pro-dev",
            "title": "Summary " + TOKEN,
            "cwd": "/home/u/.local/state/chief-of-staff/e0a62bfa274f4baf",
            "updated_at": "2026-10-01T00:00:00Z",
            "hit_count": 2,
            "jsonl_exists": True,
            "archived": False,
        },
        {
            "session_key": "sk_p1_resume",
            "session_id": "10000000-0000-0000-0000-000000000002",
            "host": "pro-dev",
            "title": "Resume " + TOKEN,
            "cwd": "/work/demo",
            "resume_cwd": "/home/u/.local/state/chief-of-staff/e0a62bfa274f4baf/sub",
            "updated_at": "2026-10-01T00:00:00Z",
            "hit_count": 1,
            "jsonl_exists": True,
            "archived": False,
        },
        {
            "session_key": "sk_p2_opener",
            "session_id": "10000000-0000-0000-0000-000000000003",
            "host": "pro-dev",
            "title": "You are the execution worker for task e0a62bfa274f4baf, attempt 1. " + TOKEN,
            "cwd": "/work/demo",
            "updated_at": "2026-10-01T00:00:00Z",
            "hit_count": 1,
            "jsonl_exists": True,
            "archived": False,
        },
        {
            "session_key": "sk_p3_8hex",
            "session_id": "10000000-0000-0000-0000-000000000004",
            "host": "pro-dev",
            "title": "cos-b4-01234567-1",
            "cwd": "/work/demo",
            "updated_at": "2026-10-01T00:00:00Z",
            "hit_count": 1,
            "jsonl_exists": True,
            "archived": False,
        },
        {
            "session_key": "sk_p3_16hex",
            "session_id": "10000000-0000-0000-0000-000000000005",
            "host": "pro-dev",
            "title": "cos-e0a62bfa274f4baf-1",
            "cwd": "/work/demo",
            "updated_at": "2026-10-01T00:00:00Z",
            "hit_count": 1,
            "jsonl_exists": True,
            "archived": False,
        },
        {
            "session_key": "sk_normal_1",
            "session_id": "20000000-0000-0000-0000-000000000001",
            "host": "pro-dev",
            "title": "Ordinary session " + TOKEN,
            "cwd": "/work/demo",
            "updated_at": "2026-10-01T00:00:00Z",
            "hit_count": 3,
            "jsonl_exists": True,
            "archived": False,
        },
        {
            "session_key": "sk_sibling_ok",
            "session_id": "20000000-0000-0000-0000-000000000002",
            "host": "pro-dev",
            "title": "Sibling path " + TOKEN,
            "cwd": "/home/u/.local/state/chief-of-staff-old/e0a62bfa274f4baf",
            "updated_at": "2026-10-01T00:00:00Z",
            "hit_count": 1,
            "jsonl_exists": True,
            "archived": False,
        },
    ]


class WorkerFilterContract(ClientCase):
    def write_local_fixtures(self):
        base = 1750000000
        entries = []

        def stamp(path, offset):
            ts = base + offset
            os.utime(path, (ts, ts))
            entries.append(path)
            return path

        # Non-workers (4 total: 3 Claude + 1 Codex)
        stamp(
            self.transcript(
                [user("Ordinary work " + TOKEN, cwd="/work/demo")],
                sid="30000000-0000-0000-0000-000000000001",
                cwd="/work/demo",
            ),
            10,
        )
        stamp(
            self.transcript(
                [user("Sibling state dir " + TOKEN, cwd="/home/u/.local/state/chief-of-staff-old/task1")],
                sid="30000000-0000-0000-0000-000000000002",
                cwd="/home/u/.local/state/chief-of-staff-old/task1",
            ),
            20,
        )
        stamp(
            self.transcript(
                [
                    user("Please inspect this brief " + TOKEN, cwd="/work/demo"),
                    assistant("Paste it here."),
                    user("You are the execution worker for task e0a62bfa274f4baf, attempt 1."),
                ],
                sid="30000000-0000-0000-0000-000000000003",
                cwd="/work/demo",
            ),
            30,
        )
        sid_codex_ok = "30000000-0000-0000-0000-000000000004"
        stamp(
            self.write_native(
                [
                    {"type": "session_meta", "payload": {"id": sid_codex_ok, "cwd": "/work/demo", "source": "cli"}},
                    {"type": "response_item", "payload": {"type": "message", "role": "user", "id": "m1",
                                                          "content": "Codex ordinary " + TOKEN}},
                ],
                sid=sid_codex_ok,
            ),
            40,
        )

        # Workers (6 total: 4 Claude + 2 Codex)
        stamp(
            self.transcript(
                [user("Task work " + TOKEN, cwd="/home/u/.local/state/chief-of-staff/e0a62bfa274f4baf")],
                sid="40000000-0000-0000-0000-000000000001",
                cwd="/home/u/.local/state/chief-of-staff/e0a62bfa274f4baf",
            ),
            50,
        )
        stamp(
            self.transcript(
                [
                    user("You are the execution worker for task e0a62bfa274f4baf, attempt 1. " + TOKEN),
                    {"type": "ai-title", "aiTitle": "Hidden opener summary"},
                ],
                sid="40000000-0000-0000-0000-000000000002",
                cwd="/work/demo",
            ),
            60,
        )
        stamp(
            self.transcript(
                [
                    user("Named 8-hex " + TOKEN),
                    {"type": "custom-title", "customTitle": "cos-b4-01234567-1"},
                ],
                sid="40000000-0000-0000-0000-000000000003",
                cwd="/work/demo",
            ),
            70,
        )
        stamp(
            self.transcript(
                [
                    user("Agent-named 16-hex " + TOKEN),
                    {"type": "agent-name", "agentName": "cos-e0a62bfa274f4baf-1"},
                ],
                sid="40000000-0000-0000-0000-000000000004",
                cwd="/work/demo",
            ),
            80,
        )
        sid_codex_p1 = "40000000-0000-0000-0000-000000000005"
        stamp(
            self.write_native(
                [
                    {"type": "session_meta", "payload": {
                        "id": sid_codex_p1,
                        "cwd": "/home/u/.local/state/chief-of-staff/e0a62bfa274f4baf/work",
                        "source": "cli",
                    }},
                    {"type": "response_item", "payload": {"type": "message", "role": "user", "id": "m1",
                                                          "content": "Codex p1 " + TOKEN}},
                ],
                sid=sid_codex_p1,
            ),
            90,
        )
        sid_codex_p2 = "40000000-0000-0000-0000-000000000006"
        stamp(
            self.write_native(
                [
                    {"type": "session_meta", "payload": {"id": sid_codex_p2, "cwd": "/work/demo", "source": "cli"}},
                    {"type": "response_item", "payload": {"type": "message", "role": "user", "id": "m0",
                                                          "content": "# AGENTS.md instructions"}},
                    {"type": "response_item", "payload": {"type": "message", "role": "user", "id": "m1",
                                                          "content": "You are the read-only reviewer for task e0a62bfa274f4baf. " + TOKEN}},
                ],
                sid=sid_codex_p2,
            ),
            100,
        )
        return entries

    def test_online_search_hides_workers_and_reports_workers_hidden(self):
        srv = FakeServer(lambda req: (200, {"sessions": _server_rows()}, {}))
        self.addCleanup(srv.close)
        self.write_config(srv.base)

        res = json.loads(self.good("search", TOKEN, "--limit", "2").stdout)
        self.assertEqual([s["session_key"] for s in res["sessions"]], ["sk_normal_1", "sk_sibling_ok"])
        self.assertEqual(res["workers_hidden"], 5)
        body = srv.of("/search")[-1]["body"]
        self.assertFalse(body["include_workers"])
        self.assertFalse(body["include_headless"])
        self.assertEqual(body["limit"], 50)

        trimmed = json.loads(self.good("search", TOKEN, "--limit", "1").stdout)
        self.assertEqual([s["session_key"] for s in trimmed["sessions"]], ["sk_normal_1"])
        self.assertEqual(trimmed["workers_hidden"], 5)
        self.assertEqual(srv.of("/search")[-1]["body"]["limit"], 50)

        shown = json.loads(self.good("search", TOKEN, "--all", "--limit", "5").stdout)
        self.assertEqual(
            [s["session_key"] for s in shown["sessions"]],
            ["sk_p1_cwd", "sk_p1_resume", "sk_p2_opener", "sk_p3_8hex", "sk_p3_16hex"],
        )
        self.assertEqual(shown["workers_hidden"], 0)
        body_all = srv.of("/search")[-1]["body"]
        self.assertTrue(body_all["include_workers"])
        self.assertTrue(body_all["include_headless"])
        self.assertEqual(body_all["limit"], 5)

    def test_offline_search_hides_claude_and_codex_workers(self):
        self.write_local_fixtures()

        expected_normal = [
            "30000000-0000-0000-0000-000000000004",
            "30000000-0000-0000-0000-000000000003",
            "30000000-0000-0000-0000-000000000002",
            "30000000-0000-0000-0000-000000000001",
        ]
        res = self.local_search(TOKEN)
        self.assertEqual([s["session_id"] for s in res["sessions"]], expected_normal)
        self.assertEqual(res["workers_hidden"], 6)

        recent = self.local_search("")
        self.assertEqual([s["session_id"] for s in recent["sessions"]], expected_normal)
        self.assertEqual(recent["workers_hidden"], 6)

        shown = self.local_search(TOKEN, "--all")
        self.assertEqual(len(shown["sessions"]), 10)
        self.assertEqual(shown["workers_hidden"], 0)

    def test_picker_online_and_offline_toggle_with_ctrl_a(self):
        self.write_local_fixtures()
        srv = FakeServer(lambda req: (200, {"sessions": _server_rows()}, {}))
        self.addCleanup(srv.close)
        self.write_config(srv.base)

        default_rows = self.rows(TOKEN, env={"FZF_PROMPT": "ccs> "}).splitlines()
        self.assertEqual([r.split("\t", 1)[0] for r in default_rows], ["sk_normal_1", "sk_sibling_ok"])
        self.assertFalse(srv.of("/search")[-1]["body"]["include_workers"])

        all_rows = self.rows(TOKEN, env={"FZF_PROMPT": "ccs:a> "}).splitlines()
        self.assertEqual(len(all_rows), 7)
        self.assertTrue(srv.of("/search")[-1]["body"]["include_workers"])

        offline_env = {"CCS_PICK": json.dumps({"offline": True}), "FZF_PROMPT": "ccs> "}
        off_default = self.rows(TOKEN, env=offline_env).splitlines()
        self.assertTrue(off_default[0].startswith("-\t"))
        self.assertEqual(len(off_default), 1 + 4)

        offline_all_env = {"CCS_PICK": json.dumps({"offline": True}), "FZF_PROMPT": "ccs:a> "}
        off_all = self.rows(TOKEN, env=offline_all_env).splitlines()
        self.assertTrue(off_all[0].startswith("-\t"))
        self.assertEqual(len(off_all), 1 + 10)

    def test_python_and_under_test_produce_identical_json(self):
        self.write_local_fixtures()
        srv = FakeServer(lambda req: (200, {"sessions": _server_rows()}, {}))
        self.addCleanup(srv.close)
        self.write_config(srv.base)

        stage = Path(self.tmp) / "py_peer"
        shutil.copytree(self.repo / "ccs", stage / "ccs", ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("session_redact.py", "session_codex.py"):
            shutil.copyfile(self.repo / "vendor/memory-mcp" / name, stage / "ccs" / name)
        py_cmd = [sys.executable, "-m", "ccs"]
        py_env = {"PYTHONPATH": str(stage)}

        for args in (
            ("search", TOKEN, "--limit", "2"),
            ("search", TOKEN, "--all", "--limit", "5"),
            ("search", "--offline", TOKEN),
            ("search", "--offline", "--all", TOKEN),
            ("search", "--offline", ""),
        ):
            with self.subTest(args=args):
                sut = self.good(*args).stdout
                peer = self.good(*args, command=py_cmd, env=py_env).stdout
                self.assertEqual(sut, peer)

        for prompt in ("ccs> ", "ccs:a> "):
            for extra in ({}, {"CCS_PICK": json.dumps({"offline": True})}):
                with self.subTest(prompt=prompt, offline=bool(extra)):
                    env_sut = dict(extra, FZF_PROMPT=prompt)
                    env_py = dict(env_sut, **py_env)
                    sut = self.good("_backend", TOKEN, env=env_sut).stdout
                    peer = self.good("_backend", TOKEN, command=py_cmd, env=env_py).stdout
                    self.assertEqual(sut, peer)
