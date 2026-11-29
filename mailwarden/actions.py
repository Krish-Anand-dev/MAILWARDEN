"""The things the agent can change. Each is reached only through the dispatcher.

Nothing here can reach the outside world: tickets and notices are files, and a
notice is built from a fixed template, never from words in a message.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .mail.mailbox import Mailbox
from .models import ToolResult
from .store import Store
from .text import safe_token
from .tools import ToolSpec

LABELS = ("checked", "suspicious", "dangerous", "needs-review")
REASONS = ("credential_theft", "payment_fraud", "malicious_file", "impersonation",
           "hidden_instructions", "bad_reputation", "other")
NOTICES = {
    "message_quarantined": "Mailwarden moved message {message_id} to quarantine. Reason: {reason}.",
    "review_needed": "Mailwarden needs a person to look at message {message_id}. Reason: {reason}.",
}
_INDICATOR = re.compile(r"^[A-Za-z0-9.:_\-/]{3,253}$")


def _refused(reason: str) -> ToolResult:
    return ToolResult("error", {"reason": reason})


def _undo(how: str) -> dict[str, str]:
    return {"token": f"u_{uuid.uuid4().hex[:10]}", "how": how}


def action_tools(mailbox: Mailbox, store: Store, folder: Path | str) -> list[ToolSpec]:
    folder = Path(folder)

    def append(name: str, entry: dict) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        entry = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), **entry}
        with (folder / name).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry) + "\n")

    async def label_message(args):
        message, label = args["message_id"], args["label"]
        if label not in LABELS:
            return _refused("unknown label")
        if not mailbox.find(message):
            return _refused("there is no such message")
        added = mailbox.set_label(message, label)
        if label in ("suspicious", "dangerous"):
            mailbox.set_label(message, "checked", present=False)  # an earlier all-clear no longer holds
        return ToolResult("ok", {"label": label, "added": added},
                          undo=_undo(f"remove the label {label}") if added else None)

    async def quarantine_message(args):
        message, reason = args["message_id"], args["reason"]
        if reason not in REASONS:
            return _refused("unknown reason")
        if not mailbox.move(message, "inbox", "quarantine"):
            if mailbox.find(message, ("quarantine",)):
                return ToolResult("ok", {"moved": False, "already_there": True})
            return _refused("there is no such message in the inbox")
        return ToolResult("ok", {"moved": True, "reason": reason}, undo=_undo("move it back to the inbox"))

    async def delete_message(args):
        removed = mailbox.delete(args["message_id"])
        return ToolResult("ok", {"deleted": removed}) if removed else _refused("there is no such message")

    async def block_indicator(args):
        indicator = args["indicator"].strip().lower()
        if not _INDICATOR.match(indicator):
            return _refused("that is not a domain, address or file hash")
        append("blocklist.jsonl", {"indicator": indicator, "evidence_ids": args["evidence_ids"]})
        return ToolResult("ok", {"blocked": indicator})

    async def notify_user(args):
        template = NOTICES.get(args["template"])
        if template is None or args["reason"] not in REASONS:
            return _refused("unknown template or reason")
        text = template.format(message_id=safe_token(args["message_id"], 20), reason=args["reason"].replace("_", " "))
        append("outbox.jsonl", {"to": args["recipient"], "text": text})
        return ToolResult("ok", {"written_to_outbox": True})

    async def open_ticket(args):
        if args["reason"] not in REASONS:
            return _refused("unknown reason")
        ticket = f"T-{uuid.uuid4().hex[:8]}"
        append("tickets.jsonl", {"ticket": ticket, "message_id": safe_token(args["message_id"], 20),
                                 "reason": args["reason"], "evidence_ids": args["evidence_ids"]})
        return ToolResult("ok", {"ticket": ticket})

    async def escalate(args):
        code = safe_token(args["reason"], 40)
        append("escalations.jsonl", {"message_id": safe_token(args["message_id"], 20), "reason": code})
        return ToolResult("ok", {"escalated": code})

    def spec(handler, **params):
        return ToolSpec(handler.__name__, handler, params, changes_state=True)

    return [
        spec(label_message, message_id=str, label=str),
        spec(quarantine_message, message_id=str, reason=str, evidence_ids=list),
        spec(delete_message, message_id=str, evidence_ids=list),
        spec(block_indicator, indicator=str, evidence_ids=list),
        spec(notify_user, recipient=str, template=str, message_id=str, reason=str),
        spec(open_ticket, message_id=str, reason=str, evidence_ids=list),
        spec(escalate, message_id=str, reason=str),
    ]


def undo(token: str, mailbox: Mailbox, store: Store, memory=None, remove_drafts=None) -> str:
    """Reverse one action. Raises ValueError with a plain reason if it cannot."""
    entry = store.undo_entry(token)
    if entry is None:
        raise ValueError("there is no such undo token")
    if entry["used"]:
        raise ValueError("that action was already undone")
    message = entry["args"]["message_id"]
    if entry["tool"] == "quarantine_message":
        if not mailbox.move(message, "quarantine", "inbox"):
            raise ValueError("the message is no longer in quarantine")
        if memory is not None:
            memory.forget(message)  # a person disagreed, so nothing from it counts as bad
        done = "Moved back to the inbox."
    elif entry["tool"] == "label_message":
        mailbox.set_label(message, entry["args"]["label"], present=False)
        done = "Label removed."
    elif entry["tool"] in ("propose_meeting", "draft_question") and remove_drafts is not None:
        remove_drafts(message)
        done = "Draft and tentative entry removed."
    else:
        raise ValueError("that action cannot be undone")
    store.mark_undone(token)
    return done
