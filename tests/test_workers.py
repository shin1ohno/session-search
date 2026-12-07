from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import unittest

import support
from support import SID, SID2, HomeCase, assistant, user

from ccs import extract, fallback, workers

VECTORS_PATH = Path(__file__).resolve().parent / "fixtures" / "cos_worker_vectors.json"


class WorkerVectors(unittest.TestCase):
    def test_predicate_vectors(self):
        data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(data["predicate"]), 30)
        for case in data["predicate"]:
            with self.subTest(id=case["id"]):
                got = workers.is_worker(
                    case["cwd_candidates"],
                    case["first_user"],
                    case["titles"],
                )
                self.assertEqual(got, case["expected"], case["id"])

    def test_server_row_vectors(self):
        data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(data["server_row"]), 10)
        for case in data["server_row"]:
            with self.subTest(id=case["id"]):
                self.assertEqual(workers.row_is_worker(case["row"]), case["expected"], case["id"])


class TranscriptClassification(HomeCase):
    def setUp(self):
        super().setUp()
        real_env = dict(self._env)
        self._orig_run = fallback._run
        fallback._run = lambda argv, **kw: subprocess.run(argv, env=real_env, **kw)

    def tearDown(self):
        fallback._run = self._orig_run
        super().tearDown()

    def write_codex(self, rows, sid=SID):
        folder = Path(self.tmp) / ".codex" / "sessions" / "2026" / "12" / "06"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / ("rollout-2026-12-06T00-00-00-" + sid + ".jsonl")
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        return str(path)

    def test_claude_p1_p2_p3_and_negatives(self):
        # P1 via relocatedCwd even with ordinary first user message and ai-title.
        p1 = self.transcript([
            user("ordinary prompt", cwd="/work/demo",
                 relocatedCwd="/home/u/.local/state/chief-of-staff/e0a62bfa274f4baf"),
            {"type": "ai-title", "aiTitle": "Friendly summary"},
        ], sid="11111111-1111-1111-1111-111111111111")
        self.assertTrue(extract.scan(p1).cos_worker)

        # P2 even when ai-title hides the opener in display title.
        p2 = self.transcript([
            user("You are the execution worker for task e0a62bfa274f4baf, attempt 1."),
            {"type": "ai-title", "aiTitle": "Investigated search bug"},
        ], sid="22222222-2222-2222-2222-222222222222")
        s2 = extract.scan(p2)
        self.assertEqual(s2.title, "Investigated search bug")
        self.assertTrue(s2.cos_worker)

        # P3 via custom-title (8-hex with slug) and via agent-name (16-hex legacy).
        p3_custom = self.transcript([
            user("ordinary prompt"),
            {"type": "custom-title", "customTitle": "cos-b4-01234567-1"},
        ], sid="33333333-3333-3333-3333-333333333333")
        self.assertTrue(extract.scan(p3_custom).cos_worker)

        p3_agent = self.transcript([
            user("ordinary prompt"),
            {"type": "ai-title", "aiTitle": "Ordinary AI Title"},
            {"type": "agent-name", "agentName": "cos-e0a62bfa274f4baf-1"},
        ], sid="44444444-4444-4444-4444-444444444444")
        s4 = extract.scan(p3_agent)
        self.assertEqual(s4.title, "Ordinary AI Title")
        self.assertTrue(s4.cos_worker)

        # Negative: opener in a later user message, first user message ordinary.
        later = self.transcript([
            user("Please review this change"),
            assistant("Sure, paste the brief."),
            user("You are the execution worker for task e0a62bfa274f4baf, attempt 1."),
        ], sid="55555555-5555-5555-5555-555555555555")
        self.assertFalse(extract.scan(later).cos_worker)

        # Negative: isMeta user message with opener is ignored; first non-meta user message is ordinary.
        meta = self.transcript([
            user("You are the execution worker for task e0a62bfa274f4baf, attempt 1.", isMeta=True),
            user("Normal interactive question"),
        ], sid="66666666-6666-6666-6666-666666666666")
        self.assertFalse(extract.scan(meta).cos_worker)

        # Negative: ai-title-only session whose first message is ordinary (even if ai-title resembles C-NAME).
        ai_only = self.transcript([
            user("Fix sidebar spacing"),
            {"type": "ai-title", "aiTitle": "cos-b4-01234567-1"},
        ], sid="77777777-7777-7777-7777-777777777777")
        self.assertFalse(extract.scan(ai_only).cos_worker)

    def test_codex_rollout_p1_and_p2(self):
        sid_p1 = "aaaaaaaa-0000-0000-0000-000000000001"
        p1 = self.write_codex([
            {"type": "session_meta", "payload": {"id": sid_p1,
                                                 "cwd": "/home/u/.local/state/chief-of-staff/e0a62bfa274f4baf",
                                                 "source": "cli"}},
            {"type": "response_item", "payload": {"type": "message", "role": "user", "id": "m1",
                                                  "content": "ordinary task"}},
        ], sid=sid_p1)
        self.assertTrue(extract.scan(p1).cos_worker)

        sid_p2 = "aaaaaaaa-0000-0000-0000-000000000002"
        p2 = self.write_codex([
            {"type": "session_meta", "payload": {"id": sid_p2, "cwd": "/work/demo", "source": "cli"}},
            {"type": "response_item", "payload": {"type": "message", "role": "user", "id": "m0",
                                                  "content": "# AGENTS.md instructions for repo"}},
            {"type": "response_item", "payload": {"type": "message", "role": "user", "id": "m1",
                                                  "content": "You are the execution worker for task e0a62bfa274f4baf, attempt 1."}},
        ], sid=sid_p2)
        self.assertTrue(extract.scan(p2).cos_worker)

        sid_ok = "aaaaaaaa-0000-0000-0000-000000000003"
        ok = self.write_codex([
            {"type": "session_meta", "payload": {"id": sid_ok, "cwd": "/work/demo", "source": "cli"}},
            {"type": "response_item", "payload": {"type": "message", "role": "user", "id": "m1",
                                                  "content": "Help me debug tests"}},
        ], sid=sid_ok)
        self.assertFalse(extract.scan(ok).cos_worker)

    def test_fallback_filters_workers_unless_include_headless(self):
        p_norm = self.transcript([user("shared needle normal")], sid=SID)
        p_work = self.transcript([
            user("You are the execution worker for task e0a62bfa274f4baf, attempt 1. shared needle"),
        ], sid=SID2)
        os.utime(p_norm, (1800000001, 1800000001))
        os.utime(p_work, (1800000002, 1800000002))

        stats = {}
        default_hits = fallback.search("shared needle", stats=stats)
        self.assertEqual([s.session_id for s in default_hits], [SID])
        self.assertEqual(stats["workers_hidden"], 1)

        stats_all = {}
        all_hits = fallback.search("shared needle", include_headless=True, stats=stats_all)
        self.assertEqual([s.session_id for s in all_hits], [SID2, SID])
        self.assertEqual(stats_all["workers_hidden"], 0)


if __name__ == "__main__":
    unittest.main()
