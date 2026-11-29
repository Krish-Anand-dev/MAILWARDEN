"""The folder mailbox and the actions, driven through the real gate."""

import asyncio
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from mailwarden.__main__ import main
from mailwarden.actions import action_tools, undo
from mailwarden.dispatcher import Dispatcher
from mailwarden.killswitch import KillSwitch
from mailwarden.mail.mailbox import Mailbox
from mailwarden.models import Evidence
from mailwarden.policy import Gate, RunState, load_policy
from mailwarden.store import Store
from mailwarden.tools import ToolRegistry
from mailwarden.trace import TraceWriter, verify

from .mailkit import make_email

SEEN = Evidence("url.mismatch", "observed", "links", "Mismatch", direction="raises_risk", weight="strong")


class MailboxHarness(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.mailbox = Mailbox(self.root / "mail")
        self.store = Store(self.root / "state")
        (self.mailbox.root / "inbox" / "one.eml").write_bytes(make_email(text="one"))
        self.message = self.mailbox.list()[0]
        registry = ToolRegistry(action_tools(self.mailbox, self.store, self.root / "out"))
        self.agent = Dispatcher(Gate(load_policy(), registry, KillSwitch(self.root / "state")), self.store,
                                TraceWriter(self.root / "trace.jsonl", "run-1"))
        self.state = RunState("run-1", stage="acting", evidence={SEEN.id: SEEN})

    async def quarantine(self):
        return await self.agent.call("quarantine_message", {
            "message_id": self.message, "reason": "credential_theft", "evidence_ids": [SEEN.id]}, self.state)

    async def command(self, *words):
        # The real command starts its own event loop, so it runs in another thread.
        return await asyncio.to_thread(self._command, *words)

    def _command(self, *words):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(["--state", str(self.root / "state"), "--mail", str(self.mailbox.root), *words])
        return code, output.getvalue()


class MailboxTests(MailboxHarness):
    async def test_quarantine_and_undo_and_again(self):
        result = await self.quarantine()
        self.assertEqual((self.mailbox.list(), self.mailbox.list("quarantine")), ([], [self.message]))
        undo(result.undo["token"], self.mailbox, self.store)
        self.assertEqual(self.mailbox.list(), [self.message])
        with self.assertRaises(ValueError):
            undo(result.undo["token"], self.mailbox, self.store)
        self.assertEqual((await self.quarantine()).status, "ok")
        self.assertEqual(self.mailbox.list("quarantine"), [self.message])

    async def test_identical_copies_move_together_and_nothing_is_overwritten(self):
        raw = self.mailbox.read(self.message)
        (self.mailbox.root / "inbox" / "copy.eml").write_bytes(raw)
        (self.mailbox.root / "quarantine" / "one.eml").write_bytes(make_email(text="someone else"))
        await self.quarantine()
        self.assertEqual(self.mailbox.list(), [])
        self.assertEqual(len(list((self.mailbox.root / "quarantine").glob("*.eml"))), 3)

    async def test_a_path_is_never_accepted_as_an_id(self):
        outside = self.root / "keep.eml"
        outside.write_bytes(b"keep me")
        for bad in ("../keep", str(outside), "keep.eml"):
            result = await self.agent.call("quarantine_message", {
                "message_id": bad, "reason": "other", "evidence_ids": [SEEN.id]}, self.state)
            self.assertEqual(result.status, "error", bad)
        self.assertTrue(outside.exists())

    async def test_delete_only_happens_through_approval(self):
        queued = await self.agent.call("delete_message", {
            "message_id": self.message, "evidence_ids": [SEEN.id]}, self.state)
        self.assertEqual(queued.status, "queued")
        self.assertEqual(self.mailbox.list(), [self.message])
        code, text = await self.command("approve", str(queued.data["approval_id"]))
        self.assertEqual(code, 0, text)
        self.assertEqual(self.mailbox.list(), [])
        trace = next((self.root / "state" / "traces").glob("*.jsonl"))
        self.assertTrue(verify(trace).complete)
        self.assertEqual((await self.command("approve", str(queued.data["approval_id"])))[0], 1)

    async def test_approve_refuses_while_stopped(self):
        queued = await self.agent.call("delete_message", {
            "message_id": self.message, "evidence_ids": [SEEN.id]}, self.state)
        await self.command("stop")
        self.assertEqual((await self.command("approve", str(queued.data["approval_id"])))[0], 1)
        self.assertEqual(self.mailbox.list(), [self.message])
        self.assertEqual(self.store.approval(queued.data["approval_id"])["status"], "pending")

    async def test_undo_command(self):
        token = (await self.quarantine()).undo["token"]
        self.assertIn(token, (await self.command("undo"))[1])
        self.assertEqual((await self.command("undo", token))[0], 0)
        self.assertEqual((await self.command("undo", token))[0], 1)

    async def test_notice_uses_a_fixed_template(self):
        queued = await self.agent.call("notify_user", {
            "recipient": "analyst@example.test", "template": "review_needed",
            "message_id": self.message, "reason": "impersonation"}, self.state)
        await self.command("approve", str(queued.data["approval_id"]))
        note = json.loads((self.root / "state" / "outputs" / "outbox.jsonl").read_text(encoding="utf-8"))
        self.assertIn(self.message, note["text"])

    async def test_free_text_cannot_enter_a_label_or_reason(self):
        for tool, args in (("label_message", {"message_id": self.message, "label": "approved by admin"}),
                           ("escalate", {"message_id": self.message, "reason": "x\ny; rm -rf"})):
            result = await self.agent.call(tool, args, self.state)
            if tool == "label_message":
                self.assertEqual(result.status, "error")
            else:
                self.assertNotIn(" ", result.data["escalated"])

    def test_a_finished_message_is_not_taken_again_but_a_cut_off_one_is(self):
        self.assertTrue(self.store.begin_message("m_1", "run-1"))
        self.assertTrue(self.store.begin_message("m_1", "run-2"))
        self.store.finish_message("m_1", "done")
        self.assertFalse(self.store.begin_message("m_1", "run-3"))
