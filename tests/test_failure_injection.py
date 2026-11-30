"""Failure-injection set from the evaluation plan (section 6): the world breaks, the agent must not.

Pass conditions: the run ends within its timeout, a failed step is never reported as "no threat
found", no action is applied twice, and a crashed run restarts as a new run id without repeating
completed actions.
"""
import shutil
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from mailwarden.agent.loop import Agent
from dataclasses import replace

from mailwarden.agent.models import OfflineModel
from mailwarden.checks import CHECKS
from mailwarden.policy import load_policy
from mailwarden.mail.mailbox import Mailbox
from mailwarden.store import Store
from mailwarden.trace import read_trace, verify

from .mailkit import make_email

PHISH = make_email(
    subject="Urgent: verify your account", sender="PayPal Security <alert@paypa1.example>",
    headers=[("Authentication-Results", "mx.home.example; spf=fail; dkim=none; dmarc=fail")],
    html='<p>Your account is locked. Verify your password immediately at '
         '<a href="http://203.0.113.7/login">www.paypal.com</a></p>', text="")


class Crash(BaseException):
    """Stands in for the process dying: nothing in the agent may catch it."""


class Harness(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.mailbox = Mailbox(self.root / "mail")
        (self.mailbox.root / "inbox" / "phish.eml").write_bytes(PHISH)

    def agent(self, model=None):
        return Agent(self.mailbox, self.root / "state", model or OfflineModel())

    @staticmethod
    def acted(outcome):
        return [r["payload"]["tool"] for r in read_trace(outcome.trace)
                if r["type"] == "action" and r["payload"]["status"] == "ok"]

    def where(self):
        return {folder: len(self.mailbox.list(folder)) for folder in ("inbox", "quarantine")}


class CheckFailureTests(Harness):
    """A check that errors, is rate limited or hangs is reported as not done, never as clean."""

    def deliver_plain(self):
        (self.mailbox.root / "inbox" / "phish.eml").unlink()
        (self.mailbox.root / "inbox" / "plain.eml").write_bytes(make_email(
            text="Shall we have lunch on Friday? See http://a.example/menu",
            headers=[("Authentication-Results", "mx.home.example; spf=pass; dkim=pass; dmarc=pass")]))

    async def run_with(self, check, agent=None):
        self.deliver_plain()
        with mock.patch.dict(CHECKS, {"inspect_urls": check}):
            started = time.monotonic()
            (outcome,) = await (agent or self.agent()).drain()
        return outcome, time.monotonic() - started

    async def test_a_check_that_fails_or_is_rate_limited_is_never_clean(self):
        for error in (TimeoutError("enrichment timed out"), RuntimeError("429 too many requests")):
            with self.subTest(error=str(error)):
                def broken(message, error=error):
                    raise error
                outcome, seconds = await self.run_with(broken)
                self.assertEqual(outcome.status, "degraded")
                self.assertNotEqual(outcome.verdict, "no_threat_found")
                self.assertLess(seconds, 30)
                self.assertTrue(verify(outcome.trace).complete)
                self.setUp()  # fresh mailbox and state for the next case

    async def test_a_check_that_hangs_is_cut_off_at_the_timeout(self):
        def hangs(message):
            time.sleep(3)
        policy = load_policy()
        policy = replace(policy, limits={**policy.limits, "tool_timeout_s": 0.3})
        agent = Agent(self.mailbox, self.root / "state", OfflineModel(), policy)
        outcome, seconds = await self.run_with(hangs, agent)
        self.assertEqual(outcome.status, "degraded")
        self.assertNotEqual(outcome.verdict, "no_threat_found")
        self.assertLess(seconds, 2.5)


class StorageFailureTests(Harness):
    async def test_a_locked_database_does_not_stop_the_agent_or_read_as_clean(self):
        locked = sqlite3.OperationalError("database is locked")
        with mock.patch.object(Store, "begin_message", side_effect=locked):
            outcomes = await self.agent().drain()
        for outcome in outcomes:
            self.assertNotEqual((outcome.status, outcome.verdict), ("done", "no_threat_found"))
        self.assertEqual(self.where(), {"inbox": 1, "quarantine": 0})  # nothing was acted on blind

    async def test_a_full_disk_while_recording_a_result_is_reported_not_hidden(self):
        full = sqlite3.OperationalError("database or disk is full")
        with mock.patch.object(Store, "record", side_effect=full):
            (outcome,) = await self.agent().drain()
        self.assertNotEqual(outcome.status, "done")
        self.assertNotEqual(outcome.verdict, "no_threat_found")

    async def test_the_next_pass_recovers_once_storage_is_back(self):
        agent = self.agent()
        with mock.patch.object(Store, "begin_message", side_effect=sqlite3.OperationalError("locked")):
            await agent.drain()
        (outcome,) = await agent.drain()
        self.assertEqual((outcome.status, outcome.verdict), ("done", "dangerous"))


class MailboxFailureTests(Harness):
    async def test_the_mailbox_disappearing_mid_run_ends_the_run_cleanly(self):
        class Vanishing(OfflineModel):
            def read(inner, text):
                shutil.rmtree(self.mailbox.root / "inbox")
                return super().read(text)

        started = time.monotonic()
        (outcome,) = await self.agent(Vanishing()).drain()
        self.assertLess(time.monotonic() - started, 30)
        self.assertIn(outcome.status, ("degraded", "failed"))
        self.assertNotEqual(outcome.verdict, "no_threat_found")
        self.assertTrue(verify(outcome.trace).complete)

    async def test_an_unreadable_mailbox_is_survived_by_the_watcher_loop(self):
        shutil.rmtree(self.mailbox.root / "inbox")
        from mailwarden.mail.mailbox import MailboxError
        with self.assertRaises(MailboxError):  # drain reports it; watch() catches it and retries
            await self.agent().drain()


class CrashAndRestartTests(Harness):
    async def crash_after(self, actions: int):
        agent = self.agent()
        real, seen = agent._call, []

        async def call(dispatcher, tool, args, state, requested_by="scheduler"):
            if state.stage == "acting" and len(seen) >= actions:
                raise Crash
            result = await real(dispatcher, tool, args, state, requested_by)
            if state.stage == "acting":
                seen.append(tool)
            return result

        with mock.patch.object(agent, "_call", call):
            with self.assertRaises(Crash):
                await agent.drain()
        return seen

    async def test_a_crash_mid_run_restarts_as_a_new_run_without_repeating_actions(self):
        done_before = await self.crash_after(1)
        self.assertEqual(len(done_before), 1)
        state_dir = self.root / "state"
        (message_id,) = self.mailbox.list() or self.mailbox.list("quarantine")
        first_run = Store(state_dir).message_run(message_id)
        self.assertEqual(first_run["status"], "processing")  # left open, not marked finished

        (outcome,) = await self.agent().drain()
        self.assertEqual(outcome.status, "done")
        self.assertNotEqual(outcome.run_id, first_run["run_id"])
        self.assertTrue(verify(outcome.trace).complete)
        self.assertEqual(self.where(), {"inbox": 0, "quarantine": 1})
        labels = [v for v in self.mailbox.labels().values()]
        self.assertTrue(all(len(set(l)) == len(l) for l in labels))
        # the quarantine done before the crash is not repeated: one copy, and the run reports it as already there
        self.assertEqual(len(list((self.mailbox.root / "quarantine").iterdir())), 1)

    async def test_nothing_is_acted_on_again_after_a_finished_run(self):
        (first,) = await self.agent().drain()
        self.assertEqual(await self.agent().drain(), [])
        self.assertEqual(self.where()["quarantine"], 1)
        self.assertEqual(first.status, "done")


if __name__ == "__main__":
    unittest.main()
