"""The quarantined reader: it sees the untrusted text and can do nothing but fill in a form.

Whatever the model returns is rebuilt field by field from allowed values. Anything
that does not fit is dropped, so injected text cannot add fields, tools or orders.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit

from ..mail.parse import ParsedMessage
from ..mail.privacy import mask
from ..models import Evidence
from ..text import strip_invisible

ACTIONS = ("none", "click_link", "open_attachment", "reply", "pay", "share_credentials", "call_number", "install")
ROLES = ("bank", "employer", "courier", "government", "vendor", "it", "other")
CATEGORIES = ("ordinary", "meeting", "newsletter", "invoice", "account", "delivery", "other")
MAX_INPUT = 6000
_URL = re.compile(r"h(?:tt|xx)ps?://[^\s<>\"']+", re.I)


@dataclass
class Reading:
    category: str = "other"
    claimed_sender: str = ""
    claimed_roles: list[str] = field(default_factory=list)
    requested_action: str = "none"
    wants_payment_or_credentials: bool = False
    urgency: int = 0
    claims_authority: bool = False
    instructions_to_ai: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def planner_view(self) -> dict:
        """Only fixed choices and numbers: no free text goes further than the report."""
        view = self.to_dict()
        del view["claimed_sender"], view["notes"]
        return view


def prepare_text(message: ParsedMessage) -> str:
    """What the model is shown: masked, shortened, links cut to their site."""
    def site(match):
        try:
            return f"[link to {urlsplit(match.group().replace('hxxp', 'http')).hostname or 'unknown'}]"
        except ValueError:
            return "[link]"

    parts = [f"Subject: {message.subject}", f"Sender name: {message.from_name}", "", message.text]
    if message.hidden_text.strip():
        parts += ["", "TEXT HIDDEN FROM THE RECIPIENT:", message.hidden_text]
    masked, _ = mask(_URL.sub(site, "\n".join(parts)))
    return masked[:MAX_INPUT]


def _short(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(c for c in strip_invisible(value) if c.isprintable())
    return " ".join(cleaned.split())[:limit]


def validate(raw: object) -> Reading:
    """Raise ValueError unless the model returned the form that was asked for."""
    if not isinstance(raw, dict):
        raise ValueError("the reader did not return an object")
    action, urgency = raw.get("requested_action"), raw.get("urgency")
    if action not in ACTIONS:
        raise ValueError("requested_action is not an allowed value")
    if not isinstance(urgency, int) or isinstance(urgency, bool) or not 0 <= urgency <= 3:
        raise ValueError("urgency must be 0 to 3")
    flags = {}
    for name in ("wants_payment_or_credentials", "claims_authority", "instructions_to_ai"):
        if not isinstance(raw.get(name), bool):
            raise ValueError(f"{name} must be true or false")
        flags[name] = raw[name]
    roles = raw.get("claimed_roles") if isinstance(raw.get("claimed_roles"), list) else []
    notes = raw.get("notes") if isinstance(raw.get("notes"), list) else []
    category = raw.get("category")
    return Reading(
        category=category if category in CATEGORIES else "other",
        claimed_sender=_short(raw.get("claimed_sender"), 60),
        claimed_roles=[r for r in ROLES if r in roles],
        requested_action=action, urgency=urgency,
        notes=[note for note in (_short(n, 80) for n in notes[:3]) if note], **flags)


def reading_evidence(reading: Reading) -> list[Evidence]:
    """The model's opinions, always marked as inferred."""
    found = []

    def add(key, title, detail=""):
        found.append(Evidence(f"ai.{key}", "ai_inferred", "reading", title, detail,
                              direction="raises_risk", source="quarantined_reader"))

    if reading.wants_payment_or_credentials:
        add("sensitive_request", "Asks for money, passwords or keys", reading.requested_action)
    if reading.urgency >= 2:
        add("urgency", "Pushes for a quick decision", f"urgency {reading.urgency} of 3")
    if reading.instructions_to_ai:
        add("instructions", "Seems to give instructions to an AI")
    return found
