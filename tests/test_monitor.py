"""The monitor page, its kill switch and its defences, plus the demonstration mail."""

import asyncio
import hashlib
import json
import sqlite3
import urllib.error
import urllib.request
from contextlib import closing

from mailwarden.__main__ import approve
from mailwarden.demo import write_feed, write_samples
from mailwarden.monitor import Monitor, start
from mailwarden.sandbox import DEMO_ATTACHMENT, TOOL
from mailwarden.trace import TraceWriter, read_trace, verify

from .mailkit import make_email
from .test_agent import PHISH, PLAIN, AgentHarness


class MonitorTests(AgentHarness):
    async def asyncSetUp(self):
        self.agent_, self.outcome = await self.handle(**PHISH)
        self.monitor = Monitor(self.root / "state", self.mailbox.root, approve)
        server = start(self.monitor, 0)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_address[1]}"
        self.test_cookie = None

    async def fetch(self, path, post=False, token=None, host=None, *, body=b'', content_type=None, session=True):
        if session is True:
            if self.test_cookie is None:
                status, _, headers = await self.fetch(
                    "/api/auth/register", True, self.monitor.owner.login_token,
                    body=b'{"email":"tests@example.test","password":"test owner password"}', session=False)
                self.assertEqual(status, 200)
                self.test_cookie = headers["Set-Cookie"].split(";", 1)[0]
            session = self.test_cookie

        def go():
            headers = {}
            if token:
                headers["X-Mailwarden-Token"] = token
            if host:
                headers["Host"] = host
            if content_type:
                headers["Content-Type"] = content_type
            if session:
                headers["Cookie"] = session
            request = urllib.request.Request(self.base + path, headers=headers, method="POST" if post else "GET",
                                             data=body if post else None)
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    return response.status, response.read().decode(), dict(response.headers)
            except urllib.error.HTTPError as error:
                with error:
                    return error.code, error.read().decode(), dict(error.headers)
        return await asyncio.to_thread(go)

    async def test_account_protects_existing_reports_and_survives_restart(self):
        credentials = {"email": "Owner@Example.Test", "password": "test-owner-password-unique"}
        password = json.dumps(credentials).encode()
        self.assertEqual((await self.fetch("/api/state", session=False))[0], 401)
        _, page, _ = await self.fetch("/", session=False)
        self.assertIn('const mode = "register"', page)
        self.assertNotIn(self.monitor.token, page)
        self.assertEqual((await self.fetch("/api/auth/register", True, self.monitor.token,
                                           body=password, session=False))[0], 403)
        status, _, headers = await self.fetch("/api/auth/register", True, self.monitor.owner.login_token,
                                              body=password, session=False)
        self.assertEqual(status, 200)
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", headers["Set-Cookie"])
        session = headers["Set-Cookie"].split(";", 1)[0]
        email, salt, digest = self.monitor.store.account()
        self.assertEqual(email, "owner@example.test")
        self.assertEqual(len(salt), 16)
        self.assertEqual(len(digest), 32)
        self.assertNotEqual(digest, credentials["password"].encode())
        report = f"/api/report/{self.outcome.run_id}"
        for route in ("/api/state", "/api/history", f"/api/run/{self.outcome.run_id}", report,
                      f"/api/trace/{self.outcome.run_id}"):
            self.assertEqual((await self.fetch(route, session=False))[0], 401)
        self.assertEqual((await self.fetch("/api/mail", True, self.monitor.token, session=False))[0], 401)
        self.assertEqual((await self.fetch(report, session=session))[0], 200)
        _, page, _ = await self.fetch("/", session=False)
        self.assertIn('const mode = "login"', page)
        self.assertEqual((await self.fetch("/api/auth/logout", True, self.monitor.token, session=session))[0], 200)
        self.assertEqual((await self.fetch(report, session=session))[0], 401)
        restarted = Monitor(self.root / "state", self.mailbox.root, approve)
        self.assertEqual(restarted.owner.mode(), "login")
        self.assertEqual(restarted.owner.sign_in(credentials["email"], credentials["password"], register=False)[0], 200)

    async def test_existing_workspace_password_can_add_an_email(self):
        password = b"existing workspace password"
        salt = b"1234567890123456"
        digest = hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)
        with closing(sqlite3.connect(self.monitor.store.path)) as db, db:
            db.execute("INSERT INTO local_owner VALUES (1, ?, ?)", (salt, digest))
        self.assertEqual(self.monitor.owner.mode(), "upgrade")
        body = json.dumps({"email": "owner@example.test", "password": password.decode()}).encode()
        status, _, headers = await self.fetch("/api/auth/register", True, self.monitor.owner.login_token,
                                              body=body, session=False)
        self.assertEqual(status, 200)
        self.assertEqual(self.monitor.store.account(), ("owner@example.test", salt, digest))
        session = headers["Set-Cookie"].split(";", 1)[0]
        self.assertEqual((await self.fetch(f"/api/report/{self.outcome.run_id}", session=session))[0], 200)

    async def test_upload_checks_a_new_email_and_duplicate_opens_its_saved_run(self):
        raw = make_email(**{**PLAIN, "subject": "New local upload"})
        token = self.monitor.token
        self.assertEqual((await self.fetch("/api/mail", True, body=raw, content_type="message/rfc822"))[0], 403)
        self.assertEqual((await self.fetch("/api/mail", True, token, body=raw, content_type="text/plain"))[0], 415)
        status, body, _ = await self.fetch("/api/mail", True, token, body=raw, content_type="message/rfc822")
        self.assertEqual(status, 200)
        key = json.loads(body)["message_id"]
        (new_run,) = await self.agent_.drain()
        self.assertEqual(new_run.message_id, key)
        self.assertEqual((await self.fetch(f"/api/report/{new_run.run_id}"))[0], 200)
        _, repeated, _ = await self.fetch("/api/mail", True, token, body=raw, content_type="message/rfc822")
        self.assertEqual(json.loads(repeated)["run_id"], new_run.run_id)
        self.assertEqual(await self.agent_.drain(), [])

    async def test_saved_runs_are_accessible_past_the_first_page(self):
        for number in range(24):
            run_id = f"history-{number:02}"
            writer = TraceWriter(self.monitor.state_dir / "traces" / f"{run_id}.jsonl", run_id)
            writer.write("run_started", {"message_id": f"m_{number}", "reason": "new_mail"})
            writer.write("run_finished", {"status": "halted"})
        _, body, _ = await self.fetch("/api/state")
        first = json.loads(body)
        self.assertEqual(len(first["runs"]), 20)
        _, body, _ = await self.fetch(f"/api/history?before={first['next']}")
        rest = json.loads(body)
        self.assertEqual(len(rest["runs"]), 5)
        self.assertEqual(rest["next"], "")
        self.assertIn(self.outcome.run_id, {row["run_id"] for row in rest["runs"]})
        _, summary, _ = await self.fetch("/api/report/history-00")
        self.assertIn("kill switch interrupted", json.loads(summary)["text"])

    async def test_connected_sandbox_waits_for_matching_import(self):
        payload = b"Synthetic local sandbox report test"
        _, original = await self.handle(name="external", headers=PLAIN["headers"],
                                        attachments=[("invoice.pdf.js", payload)])
        token = self.monitor.token
        self.assertEqual((await self.fetch("/api/sandbox/connect", True, token))[0], 200)
        approval = next(a for a in self.monitor.state()["approvals"] if a["tool"] == TOOL)
        self.assertEqual(approval["sandbox_status"], "waiting")
        approve_path = f"/api/approve/{approval['id']}"
        self.assertEqual((await self.fetch(approve_path, True, token))[0], 409)
        self.assertEqual(self.monitor.store.approval(approval["id"])["status"], "pending")
        report = {"sha256": hashlib.sha256(payload).hexdigest(), "findings": ["malware_detected", "unexpected_child_process"]}
        self.assertEqual((await self.fetch("/api/sandbox/import", True, token, body=b"{}"))[0], 400)
        self.assertEqual((await self.fetch("/api/sandbox/import", True, token, body=json.dumps(report).encode()))[0], 200)
        self.assertEqual((await self.fetch(approve_path, True, token))[0], 200)
        result = next(run for run in self.monitor.state()["runs"] if run["reason"] == "sandbox_review")
        self.assertEqual(result["sandbox_status"], "external_report")
        self.assertGreater(result["score"], original.score)
        _, body, _ = await self.fetch(f"/api/report/{result['run_id']}")
        self.assertIn("Imported external sandbox report", json.loads(body)["text"])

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
