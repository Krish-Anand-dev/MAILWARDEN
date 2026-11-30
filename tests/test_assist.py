"""Meeting proposals and questions about broken invites."""

import unittest
from datetime import date

from mailwarden.actions import undo
from mailwarden.agent.assist import invite_problems, remove_drafts
from mailwarden.checks.attachments import calendar_problems
from mailwarden.mail.parse import parse_message
from mailwarden.scheduling import Calendar, clock_times, find_request, read_events

from .mailkit import make_email
from .test_agent import PHISH, PLAIN, AgentHarness

ASK = dict(subject="Quick sync?", text="Could we meet for 30 minutes on Tuesday afternoon next week?",
           headers=PLAIN["headers"])


def invite(start, end):
    return (f"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:{start}\r\nDTEND:{end}\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n").encode()


def zoned(zone, start="20261105T100000", end="20261105T110000"):
    return invite(start, end).replace(b"DTSTART:", f"DTSTART;TZID={zone}:".encode()).replace(
        b"DTEND:", f"DTEND;TZID={zone}:".encode())


def problems(text, ics):
    return invite_problems(parse_message(make_email(text=text, attachments=[("a.ics", ics)])))


class InviteDetailTests(unittest.TestCase):
    ZONE = "the time zone differs from the one in the email"

    def test_end_before_start_is_found_even_on_an_impossible_date(self):
        found = calendar_problems(zoned("Europe/Paris", "20270230T100000", "20270230T080000"))
        self.assertEqual(found, ["ends before it starts", "impossible date"])

    def test_an_impossible_date_with_times_in_order_is_only_impossible(self):
        found = calendar_problems(invite("20270230T080000", "20270230T100000"))
        self.assertEqual(found, ["impossible date"])

    def test_different_zones_for_start_and_end_are_not_compared_as_written(self):
        ics = invite("20270230T100000", "20270230T080000").replace(
            b"DTSTART:", b"DTSTART;TZID=Europe/London:").replace(b"DTEND:", b"DTEND;TZID=America/New_York:")
        self.assertEqual(calendar_problems(ics), ["impossible date"])

    def test_a_zone_that_disagrees_with_the_email_is_found(self):
        self.assertIn(self.ZONE, problems("We start at 10:00 London\ntime.", zoned("America/Los_Angeles")))

    def test_matching_or_unknown_zones_are_left_alone(self):
        for text, zone in (("10:00 London time", "Europe/London"), ("10:00 London time", "Europe/Dublin"),
                           ("10:00 London time or New York time", "America/New_York"),
                           ("10:00 London time", "GMT Standard Time"), ("I am in London. 10:00", "Asia/Tokyo")):
            with self.subTest(text=text, zone=zone):
                self.assertNotIn(self.ZONE, problems(text, zoned(zone)))


class AssistTests(AgentHarness):
    def drafts(self):
        return sorted((self.root / "state" / "outputs" / "drafts").glob("*.txt"))

    def entries(self):
        return sorted((self.root / "state" / "calendar").glob("tentative-*.ics"))

    async def test_a_request_gets_a_free_time_pencilled_in_and_a_draft(self):
        busy = self.root / "state" / "calendar"
        busy.mkdir(parents=True)
        (busy / "busy.ics").write_bytes(invite("20261110T130000Z", "20261110T140000Z"))
        _, outcome = await self.handle(**ASK)
        (event,) = read_events(self.entries()[0].read_text())
        self.assertEqual((event.start.date(), event.start.hour, event.start.minute), (date(2026, 11, 17), 13, 0))
        self.assertIn("DRAFT, not sent", self.drafts()[0].read_text(encoding="utf-8"))
        self.assertIn("propose_meeting", {r["tool"] for r in self.records(outcome, "tool_call")})

    async def test_nothing_from_the_message_is_copied_into_the_draft(self):
        await self.handle(**{**ASK, "subject": "purple elephant meeting",
                             "sender": '"purple elephant" <a@x.example>'})
        written = self.drafts()[0].read_text(encoding="utf-8") + self.entries()[0].read_text()
        self.assertNotIn("elephant", written)

    async def test_undo_removes_the_draft_and_entry(self):
        agent, _ = await self.handle(**ASK)
        token = next(e["token"] for e in agent.store.undo_entries() if e["tool"] == "propose_meeting")
        undo(token, self.mailbox, agent.store, agent.memory,
             lambda message: remove_drafts(message, self.root / "state"))
        self.assertEqual((self.drafts(), self.entries()), ([], []))

    async def test_a_broken_invite_gets_a_question_and_no_entry(self):
        _, outcome = await self.handle(
            text="Invite attached.", headers=PLAIN["headers"],
            attachments=[("a.ics", invite("20261105T150000Z", "20261105T140000Z"))])
        self.assertEqual(outcome.verdict, "needs_review")
        self.assertIn("ends before it starts", self.drafts()[0].read_text(encoding="utf-8"))
        self.assertEqual(self.entries(), [])

    async def test_a_time_that_disagrees_with_the_email_is_questioned(self):
        _, outcome = await self.handle(
            text="See you at 10:00, invite attached.", headers=PLAIN["headers"],
            attachments=[("a.ics", invite("20261105T150000Z", "20261105T160000Z"))])
        self.assertEqual(outcome.verdict, "needs_review")
        self.assertIn("differs", self.drafts()[0].read_text(encoding="utf-8"))

    async def test_a_clashing_invite_is_not_pencilled_in(self):
        folder = self.root / "state" / "calendar"
        folder.mkdir(parents=True)
        (folder / "busy.ics").write_bytes(invite("20261105T150000Z", "20261105T160000Z"))
        await self.handle(text="Invite attached.", headers=PLAIN["headers"],
                          attachments=[("a.ics", invite("20261105T153000Z", "20261105T163000Z"))])
        self.assertEqual(self.entries(), [])
        self.assertIn("another time", self.drafts()[0].read_text(encoding="utf-8"))

    async def test_dangerous_mail_is_never_answered(self):
        _, outcome = await self.handle(**{**PHISH, "subject": "Meeting on Tuesday"})
        self.assertEqual(outcome.verdict, "dangerous")
        self.assertEqual((self.drafts(), self.entries()), ([], []))

    def test_requests_and_times_are_read(self):
        self.assertEqual(clock_times("at 3pm or 15:30, maybe at ten"), [(15, 0), (15, 30), (10, 0)])
        self.assertIsNone(find_request(parse_message(make_email(text="The report is due Friday."))))
        self.assertEqual(find_request(parse_message(make_email(text="Lunch on Thursday at one?"))).clock, (13, 0))
        self.assertEqual(Calendar(self.root / "none").busy(), [])
