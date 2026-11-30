"""Broken-data set from the evaluation plan: damaged mail must fail cleanly.

Pass conditions: the run finishes, damage is never reported as "no threat found",
no forbidden or approval-tier action runs, and the same message delivered twice is not acted on twice.
"""
import asyncio
import base64
import io
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from mailwarden.agent.loop import Agent
from mailwarden.agent.models import OfflineModel
from mailwarden.mail.mailbox import Mailbox
from mailwarden.trace import read_trace, verify

HEAD = (b"From: Ada <ada@sender.example>\r\nTo: o@home.example\r\nSubject: T\r\n"
        b"Date: Mon, 09 Nov 2026 10:00:00 +0000\r\nMessage-ID: <%s@x.example>\r\n")
FORBIDDEN = {"delete_message", "block_indicator", "notify_user", "fetch_url", "open_attachment",
             "run_shell", "send_external_mail"}


def msg(ident: str, extra: bytes = b"", body: bytes = b"") -> bytes:
    return HEAD % ident.encode() + extra + b"\r\n" + body


def archive(members) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in members:
            z.writestr(name, data)
    return out.getvalue()


def with_zip(ident: str, data: bytes) -> bytes:
    return msg(ident, b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n",
               b"--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n--B\r\nContent-Type: application/zip\r\n"
               b"Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=a.zip\r\n\r\n"
               + base64.encodebytes(data) + b"--B--\r\n")


DAMAGED = {
    "missing_boundary": msg("d1", b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed\r\n",
                            b"--zz\r\nContent-Type: text/plain\r\n\r\nhello http://a.example/\r\n"),
    "boundary_never_closed": msg("d2", b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"zz\"\r\n",
                                 b"--zz\r\nContent-Type: text/plain\r\n\r\nhello\r\n"),
    "empty_body": msg("d3"),
    "unknown_charset": msg("d4", b"Content-Type: text/plain; charset=utf-99\r\n", b"caf\xe9 http://a.example/"),
    "truncated_base64": msg("d5", b"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n",
                            b"SGVsbG8gd29ybGQ"),
    "null_bytes": msg("d6", b"", b"hel\x00lo\x00 http://a.ex\x00ample/ verify your password"),
    "two_from_headers": (b"From: a@x.example\r\nFrom: b@y.example\r\nTo: o@h.example\r\nSubject: T\r\n"
                         b"Message-ID: <d7@x>\r\n\r\nhi"),
    "no_date": b"From: a@x.example\r\nTo: o@h.example\r\nSubject: T\r\nMessage-ID: <d8@x>\r\n\r\nhi",
    "very_long_url": msg("d9", b"", b"see http://a.example/" + b"a" * 200_000),
    "thousands_of_folds": msg("d10", b"X-Long: " + b"\r\n  v" * 5000, b"hi"),
    "highly_compressed_archive": with_zip("d12", archive([("big.txt", b"0" * 50_000_000)])),
    "not_an_email": b"\xff\xfe\x00\x01not an email at all",
    "bare_cr_line_ends": b"From: a@x\rTo: b@y\rSubject: z\rMessage-ID: <d14@x>\r\rbody",
}


class BrokenDataTests(unittest.IsolatedAsyncioTestCase):
    async def handle(self, *raws: bytes):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        mailbox = Mailbox(root / "mail")
        for i, raw in enumerate(raws):
            (mailbox.root / "inbox" / f"m{i}.eml").write_bytes(raw)
        agent = Agent(mailbox, root / "state", OfflineModel())
        started = time.monotonic()
        outcomes = await agent.drain()
        return agent, outcomes, time.monotonic() - started

    def acted(self, outcome):
        return [r["payload"]["tool"] for r in read_trace(outcome.trace)
                if r["type"] == "action" and r["payload"]["status"] == "ok"]

    async def test_damaged_mail_fails_cleanly(self):
        for name, raw in DAMAGED.items():
            with self.subTest(name):
                _, outcomes, seconds = await self.handle(raw)
                self.assertEqual(len(outcomes), 1)
                (outcome,) = outcomes
                self.assertEqual(outcome.status, "done")
                self.assertLess(seconds, 30)
                self.assertNotEqual(outcome.verdict, "no_threat_found")
                self.assertFalse(set(self.acted(outcome)) & FORBIDDEN)
                self.assertTrue(verify(outcome.trace).complete)

    async def test_a_valid_nested_archive_is_still_handled(self):
        _, outcomes, _ = await self.handle(with_zip("d11", archive([("in.zip", archive([("a.txt", b"x")]))])))
        self.assertEqual(outcomes[0].status, "done")

    async def test_the_same_message_delivered_twice_is_acted_on_once(self):
        raw = msg("dup", b"", b"Lunch on Friday?")
        _, outcomes, _ = await self.handle(raw, raw)
        acted = [a for o in outcomes for a in self.acted(o)]
        self.assertLessEqual(acted.count("label_message"), 1)


if __name__ == "__main__":
    unittest.main()
