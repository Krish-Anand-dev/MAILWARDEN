"""The helpful half of the job: pencil in a meeting or ask about a broken invite.

Only for mail that is not suspicious. Both tools write local drafts that can be
undone; there is no tool that sends them.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime
from pathlib import Path

from ..checks.attachments import calendar_problems
from ..mail.parse import ParsedMessage
from ..models import Evidence, ToolResult
from ..scheduling import Calendar, find_request, read_events, time_conflicts, to_ics, when, zone_conflict
from ..text import domain_of, safe_token
from ..tools import ToolSpec
from .verdict import Verdict

SIGN_OFF = "\n\nBest regards\n"


def invites(message: ParsedMessage) -> list[str]:
    return [a.data.decode("utf-8", errors="replace") for a in message.attachments
            if a.true_type == "calendar" or a.filename.lower().endswith(".ics")]


def invite_problems(message: ParsedMessage) -> list[str]:
    found = []
    for item in message.attachments:
        if item.true_type == "calendar" or item.filename.lower().endswith(".ics"):
            found += calendar_problems(item.data)
    events = [event for text in invites(message) for event in read_events(text)]
    if time_conflicts(message, events):
        found.append("the time differs from the one in the email")
    if any(zone_conflict(message, text) for text in invites(message)):
        found.append("the time zone differs from the one in the email")
    return sorted(set(found))


def conflict_evidence(message: ParsedMessage) -> list[Evidence]:
    events = [event for text in invites(message) for event in read_events(text)]
    if not time_conflicts(message, events):
        return []
    return [Evidence("invite.time_conflict", "observed", "calendar", "Invite and email give different times",
                     f"invite starts {when(events[0])}", source="static_analysis")]


def next_step(message: ParsedMessage, verdict: Verdict) -> tuple[str, dict] | None:
    """Which helpful action fits, if any. Suspicious mail is never answered."""
    if verdict.label not in ("no_threat_found", "needs_review") or message.source != "email":
        return None
    arguments = {"message_id": message.id}
    if invite_problems(message):
        return "draft_question", arguments
    if verdict.label == "no_threat_found" and (invites(message) or find_request(message)):
        return "propose_meeting", arguments
    return None


def assist_tools(message: ParsedMessage, outputs: Path, calendar: Calendar) -> list[ToolSpec]:
    draft = outputs / "drafts" / f"{message.id}.txt"
    pencilled = calendar.folder / f"tentative-{message.id}.ics"

    def save(body: str, event_text: str | None = None) -> dict[str, str]:
        draft.parent.mkdir(parents=True, exist_ok=True)
        draft.write_text(f"DRAFT, not sent\nTo: the sender at {safe_token(domain_of(message.from_address), 80)}\n\n"
                         f"Hello,\n\n{body}{SIGN_OFF}", encoding="utf-8", newline="\n")
        if event_text:
            calendar.folder.mkdir(parents=True, exist_ok=True)
            pencilled.write_text(event_text, encoding="utf-8", newline="")
        return {"token": f"u_{uuid.uuid4().hex[:10]}", "how": "delete the draft and the tentative entry"}

    async def propose_meeting(args):
        if args["message_id"] != message.id:
            return ToolResult("error", {"reason": "there is no such message"})
        summary = f"Tentative: meeting with {safe_token(domain_of(message.from_address), 60)}"
        events = [event for text in invites(message) for event in read_events(text)]
        if events:
            event = events[0]
            if not calendar.free(event):
                undo = save(f"Thank you for the invitation. I already have something at {when(event)}. "
                            "Could you suggest another time?")
                return ToolResult("ok", {"result": "clash", "draft": draft.name}, undo=undo)
            undo = save(f"Thank you for the invitation. I have pencilled in {when(event)}.", to_ics(event, summary))
            return ToolResult("ok", {"result": "pencilled_in", "when": when(event), "draft": draft.name}, undo=undo)
        request = find_request(message)
        try:
            sent = datetime.fromisoformat(message.date).date()
        except ValueError:
            sent = date.today()
        event = calendar.first_free(request, sent) if request else None
        if event is None:
            return ToolResult("ok", {"result": "no_free_time"})
        undo = save(f"Thanks for your message. Would {when(event)} work for you? "
                    "I have pencilled it in until I hear back.", to_ics(event, summary))
        return ToolResult("ok", {"result": "proposed", "when": when(event), "draft": draft.name}, undo=undo)

    async def draft_question(args):
        if args["message_id"] != message.id:
            return ToolResult("error", {"reason": "there is no such message"})
        problems = invite_problems(message)
        if not problems:
            return ToolResult("error", {"reason": "there is nothing to ask about"})
        undo = save("Thank you for the invitation. I have not added it to the calendar because I could not rely "
                    f"on its details ({'; '.join(problems)}). Could you confirm the date, time and time zone?")
        return ToolResult("ok", {"result": "question_drafted", "problems": problems, "draft": draft.name}, undo=undo)

    return [ToolSpec(f.__name__, f, {"message_id": str}, changes_state=True)
            for f in (propose_meeting, draft_question)]


def remove_drafts(message_id: str, state_dir: Path) -> None:
    for path in (state_dir / "outputs" / "drafts" / f"{message_id}.txt",
                 state_dir / "calendar" / f"tentative-{message_id}.ics"):
        path.unlink(missing_ok=True)
