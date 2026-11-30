"""The monitor page, its kill switch and its defences, plus the demonstration mail."""

import asyncio
import json
import urllib.error
import urllib.request

from mailwarden.__main__ import approve
from mailwarden.demo import write_feed, write_samples
from mailwarden.monitor import Monitor, start
from mailwarden.sandbox import DEMO_ATTACHMENT, TOOL
from mailwarden.trace import read_trace, verify

from .test_agent import PHISH, PLAIN, AgentHarness


class MonitorTests(AgentHarness):
    async def asyncSetUp(self):
        self.agent_, self.outcome = await self.handle(**PHISH)
        self.monitor = Monitor(self.root / "state", self.mailbox.root, approve)
        server = start(self.monitor, 0)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_address[1]}"

    async def fetch(self, path, post=False, token=None, host=None):
        def go():
            headers = {}
            if token:
                headers["X-Mailwarden-Token"] = token
            if host:
                headers["Host"] = host
            request = urllib.request.Request(self.base + path, headers=headers, method="POST" if post else "GET",
                                             data=b"" if post else None)
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    return response.status, response.read().decode(), dict(response.headers)
            except urllib.error.HTTPError as error:
                return error.code, error.read().decode(), dict(error.headers)
        return await asyncio.to_thread(go)

    async def test_page_and_state_show_the_run(self):
        status, page, headers = await self.fetch("/")
        self.assertEqual(status, 200)
        self.assertIn(self.monitor.token, page)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertNotIn("__NONCE__", page)
        state = json.loads((await self.fetch("/api/state"))[1])
        self.assertEqual(state["runs"][0]["verdict"], "dangerous")
        self.assertEqual(state["approvals"][0]["tool"], "block_indicator")
        report = json.loads((await self.fetch(f"/api/report/{self.outcome.run_id}"))[1])
        self.assertIn("Dangerous", report["text"])

    async def test_changes_need_the_token_and_the_right_host(self):
        for kwargs in ({}, {"token": "guess"}, {"token": self.monitor.token, "host": "evil.example"}):
            self.assertEqual((await self.fetch("/api/stop", post=True, **kwargs))[0], 403, kwargs)
        self.assertFalse(self.monitor.switch.engaged())
        self.assertEqual((await self.fetch("/api/state", host="evil.example"))[0], 403)
        self.assertEqual((await self.fetch("/api/stop"))[0], 404)  # a plain link cannot stop it

    async def test_demo_controls_require_the_token_and_preserve_mail(self):
        inbox = self.mailbox.root / "inbox"
        local = inbox / "1-team-lunch.eml"
        local.write_bytes(b"Existing mail must be preserved.")
        self.assertEqual((await self.fetch("/api/demo", post=True))[0], 403)
        self.assertEqual((await self.fetch("/api/demo-feed", post=True))[0], 403)
        token = self.monitor.token
        self.assertEqual((await self.fetch("/api/demo", True, token))[0], 200)
        self.assertEqual(local.read_bytes(), b"Existing mail must be preserved.")
        self.assertEqual(len(list(inbox.iterdir())), 8)
        self.assertEqual((await self.fetch("/api/demo", True, token))[0], 409)
        self.assertEqual((await self.fetch("/api/demo-feed", True, token))[0], 200)
        feed = self.monitor.state_dir / "intel" / "late-report.json"
        feed.write_text("team-owned feed", encoding="utf-8")
        self.assertEqual((await self.fetch("/api/demo-feed", True, token))[0], 409)
        self.assertEqual(feed.read_text(encoding="utf-8"), "team-owned feed")
        await self.fetch("/api/stop", True, token)
        self.assertEqual((await self.fetch("/api/demo", True, token))[0], 409)

    async def test_trace_verifier_reports_missing_and_tampered_records(self):
        path = f"/api/trace/{self.outcome.run_id}"
        status, body, _ = await self.fetch(path)
        self.assertEqual(status, 200)
        check = json.loads(body)
        self.assertTrue(check["ok"])
        self.assertTrue(check["complete"])
        self.assertGreater(check["records"], 0)
        self.assertEqual((await self.fetch("/api/trace/..%2Fother"))[0], 404)
        trace = self.outcome.trace
        content = trace.read_text(encoding="utf-8")
        trace.write_text(content.replace('"type":"parsed"', '"type":"changed"', 1), encoding="utf-8")
        status, body, _ = await self.fetch(path)
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(body)["ok"])

    async def test_a_busy_port_is_refused(self):
        with self.assertRaises(OSError):
            Monitor(self.root / "state", self.mailbox.root, approve).server(int(self.base.rsplit(":", 1)[1]))

    async def test_reports_cannot_reach_other_files(self):
        for bad in ("..%2F..%2Fstate.db", "..", "a/b", "x" * 200):
            self.assertEqual((await self.fetch(f"/api/report/{bad}"))[0], 404, bad)

    async def test_recorded_sandbox_review_waits_for_approval_and_raises_score(self):
        _, original = await self.handle(
            name="recorded", headers=PLAIN["headers"], attachments=[("invoice.pdf.js", DEMO_ATTACHMENT)])
        request = next(a for a in self.monitor.state()["approvals"] if a["tool"] == TOOL)
        self.assertEqual(request["attachment"], "a1")
        self.assertIn("File name pretends to be a document", request["why"])
        self.assertEqual((await self.fetch(f"/api/approve/{request['id']}", True))[0], 403)
        self.assertFalse(any(run["reason"] == "sandbox_review" for run in self.monitor.state()["runs"]))
        self.assertEqual((await self.fetch(f"/api/approve/{request['id']}", True, self.monitor.token))[0], 200)
        review = next(run for run in self.monitor.state()["runs"] if run["reason"] == "sandbox_review")
        trace = self.monitor.state_dir / "traces" / f"{review['run_id']}.jsonl"
        self.assertTrue(verify(trace).complete)
        self.assertGreater(review["score"], original.score)
        self.assertLessEqual(review["score"], 100)
        self.assertEqual(review["verdict"], "dangerous")
        _, text, _ = await self.fetch(f"/api/report/{review['run_id']}")
        report = json.loads(text)["text"]
        self.assertIn("Recorded result from a simulated demo session", report)
        self.assertIn(original.run_id, report)
        self.assertIn(f"{original.score} → {review['score']}", report)
        self.assertIn(original.message_id, self.mailbox.list())

    async def test_unmatched_sandbox_review_preserves_score_and_ordinary_mail_queues_nothing(self):
        await self.handle(name="ordinary", headers=PLAIN["headers"], attachments=[("note.txt", DEMO_ATTACHMENT)])
        self.assertFalse(any(a["tool"] == TOOL for a in self.monitor.state()["approvals"]))
        _, original = await self.handle(
            name="unmatched", headers=PLAIN["headers"], attachments=[("invoice.pdf.js", b"Synthetic unmatched sample")])
        request = next(a for a in self.monitor.state()["approvals"] if a["tool"] == TOOL)
        self.assertEqual((await self.fetch(f"/api/approve/{request['id']}", True, self.monitor.token))[0], 200)
        review = next(run for run in self.monitor.state()["runs"] if run["reason"] == "sandbox_review")
        trace = self.monitor.state_dir / "traces" / f"{review['run_id']}.jsonl"
        result = next(row["payload"]["data"] for row in read_trace(trace) if row["type"] == "tool_result")
        self.assertEqual(result["status"], "no_sandbox_connected")
        self.assertEqual(result["score"], original.score)
        self.assertEqual(result["verdict"], original.verdict)
        _, text, _ = await self.fetch(f"/api/report/{review['run_id']}")
        self.assertIn("No sandbox connected", json.loads(text)["text"])

    async def test_reject_removes_approval_without_blocking(self):
        token = self.monitor.token
        approval = self.monitor.state()["approvals"][0]["id"]
        self.assertEqual((await self.fetch(f"/api/reject/{approval}", True, token))[0], 200)
        self.assertEqual(self.monitor.state()["approvals"], [])
        self.assertEqual(self.monitor.store.approval(approval)["status"], "rejected")
        self.assertFalse((self.monitor.state_dir / "outputs" / "blocklist.jsonl").exists())
        self.assertEqual((await self.fetch(f"/api/approve/{approval}", True, token))[0], 409)

    async def test_stop_resume_approve_and_undo(self):
        token = self.monitor.token
        self.assertEqual((await self.fetch("/api/stop", True, token))[0], 200)
        self.assertEqual(self.monitor.switch.details()["by"], "monitor_button")
        state = json.loads((await self.fetch("/api/state"))[1])
        approval, undo_token = state["approvals"][0]["id"], state["undo"][-1]["token"]
        self.assertEqual((await self.fetch(f"/api/approve/{approval}", True, token))[0], 409)
        self.assertEqual((await self.fetch(f"/api/undo/{undo_token}", True, token))[0], 409)
        await self.fetch("/api/resume", True, token)
        self.assertEqual((await self.fetch(f"/api/approve/{approval}", True, token))[0], 200)
        self.assertIn("paypa1.example",
                      (self.root / "state" / "outputs" / "blocklist.jsonl").read_text(encoding="utf-8"))
        self.assertEqual((await self.fetch(f"/api/undo/{undo_token}", True, token))[0], 200)


class DemoTests(AgentHarness):
    async def test_the_demonstration_tells_the_whole_story(self):
        write_samples(self.mailbox.root)
        agent = self.agent()
        first = await agent.drain()
        verdicts = sorted(o.verdict for o in first)
        self.assertEqual(len(verdicts), 8)
        self.assertLessEqual(verdicts.count("no_threat_found"), 3, verdicts)
        self.assertGreaterEqual(verdicts.count("dangerous"), 3)
        self.assertTrue(all(o.status == "done" for o in first))
        write_feed(self.root / "state")
        (retro,) = await agent.drain()
        self.assertEqual(retro.verdict, "dangerous")
        self.assertNotIn(retro.message_id, self.mailbox.list())
