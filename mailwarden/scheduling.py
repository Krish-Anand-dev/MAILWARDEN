"""Read a meeting request, find a free time, and draft a reply. Nothing is ever sent.

Drafts are built from days, times and numbers only. No words from the message are
copied into a draft or a calendar entry. All times are UTC.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from .mail.parse import ParsedMessage

DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_DAY = re.compile(r"\b(" + "|".join(DAYS) + r")\b", re.I)
_MEETING = re.compile(r"(?i)\b(meet(?:ing)?|call|sync|catch[ -]up|lunch|coffee|demo|review|interview|appointment"
                      r"|\d{2} ?min(?:ute)?s?|half an hour|an hour)\b")
_CLOCK = re.compile(r"(?i)\b([01]?\d|2[0-3])[:.]([0-5]\d)\s*([ap]\.?m\.?)?|\b(1[0-2]|[1-9])\s*([ap]\.?m\b)")
_WORD_CLOCK = re.compile(r"(?i)\bat (one|two|three|four|five|nine|ten|eleven|noon)\b")
_WORDS = {"nine": 9, "ten": 10, "eleven": 11, "noon": 12, "one": 13, "two": 14, "three": 15, "four": 16, "five": 17}
HOURS = {"morning": (9, 12), "afternoon": (13, 17), "any": (10, 17)}


@dataclass(frozen=True)
class Event:
    start: datetime
    end: datetime


@dataclass(frozen=True)
class Request:
    days: tuple[int, ...]  # 0 is Monday
    period: str
    minutes: int
    clock: tuple[int, int] | None
    next_week: bool


def clock_times(text: str) -> list[tuple[int, int]]:
    found = []
    for hour, minute, half, bare, bare_half in _CLOCK.findall(text):
        value, suffix = int(hour or bare), (half or bare_half).lower()
        if suffix:
            value = value % 12 + (12 if suffix.startswith("p") else 0)
        found.append((value, int(minute or 0)))
    found += [(_WORDS[word.lower()], 0) for word in _WORD_CLOCK.findall(text)]
    return found


def find_request(message: ParsedMessage) -> Request | None:
    text = f"{message.subject}\n{message.text}"
    if not _MEETING.search(text):
        return None
    days = tuple(dict.fromkeys(DAYS.index(d.lower()) for d in _DAY.findall(text)))
    next_week = bool(re.search(r"(?i)\bnext week\b", text))
    if not days and not next_week:
        return None
    low = text.lower()
    period = "morning" if "morning" in low and "afternoon" not in low else "afternoon" if "afternoon" in low else "any"
    length = re.search(r"(?i)\b(\d{2,3}) ?min", text)
    minutes = int(length.group(1)) if length else 60 if "an hour" in low or "lunch" in low else 30
    times = clock_times(message.text)
    return Request(days or (0, 1, 2, 3, 4), period, min(max(minutes, 15), 180),
                   times[0] if times else None, next_week)


def read_events(text: str) -> list[Event]:
    """Events with sensible UTC or floating times; anything else is ignored."""
    text = re.sub(r"\r?\n[ \t]", "", text)
    events = []
    for block in re.findall(r"BEGIN:VEVENT(.*?)END:VEVENT", text, re.S):
        times = {}
        for key, value in re.findall(r"^(DTSTART|DTEND)[^:\r\n]*:(\d{8}T\d{6})", block, re.M):
            try:
                times[key] = datetime.strptime(value, "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        if len(times) == 2 and timedelta(0) < times["DTEND"] - times["DTSTART"] <= timedelta(days=7):
            events.append(Event(times["DTSTART"], times["DTEND"]))
    return events


def time_conflicts(message: ParsedMessage, events: list[Event]) -> bool:
    """True if the email states clock times and none of them is when the invite starts."""
    stated = clock_times(message.text)
    return bool(stated and events) and all((e.start.hour, e.start.minute) not in stated for e in events)


# Places a writer may name, grouped where the clocks agree.
_ZONES = (
    (("london", "dublin"), ("Europe/London", "Europe/Dublin")),
    (("paris", "berlin", "madrid", "amsterdam", "rome"),
     ("Europe/Paris", "Europe/Berlin", "Europe/Madrid", "Europe/Amsterdam", "Europe/Rome")),
    (("new york", "toronto"), ("America/New_York", "America/Toronto")),
    (("los angeles", "san francisco", "vancouver"), ("America/Los_Angeles", "America/Vancouver")),
    (("mumbai", "delhi", "india"), ("Asia/Kolkata", "Asia/Calcutta")),
    (("tokyo",), ("Asia/Tokyo",)),
)
_PLACE_TIME = re.compile(r"(?i)\b(" + "|".join(p for places, _ in _ZONES for p in places) + r")\s+time\b")


def zone_conflict(message: ParsedMessage, invite: str) -> bool:
    """True if the email says "<place> time" and the invite is set in a known zone elsewhere.

    Only listed places and zones are compared; anything else is left alone.
    """
    named = {place.lower() for place in _PLACE_TIME.findall(" ".join(message.text.split()))}
    if not named:
        return False
    text = re.sub(r"\r?\n[ \t]", "", invite)
    for zone in re.findall(r'^DTSTART[^:\r\n]*?;TZID="?([A-Za-z_/]+)', text, re.M):
        for places, zones in _ZONES:
            if zone in zones and not named & set(places):
                return True
    return False


class Calendar:
    """The owner's busy times: every .ics file in one folder."""

    def __init__(self, folder: Path | str) -> None:
        self.folder = Path(folder)

    def busy(self) -> list[Event]:
        events = []
        for path in sorted(self.folder.glob("*.ics")) if self.folder.is_dir() else []:
            events += read_events(path.read_text(encoding="utf-8", errors="replace"))
        return events

    def free(self, event: Event) -> bool:
        return all(event.end <= other.start or event.start >= other.end for other in self.busy())

    def first_free(self, request: Request, after: date) -> Event | None:
        start_day = after + timedelta(days=1)
        if request.next_week:
            start_day = after + timedelta(days=7 - after.weekday())
        low, high = HOURS[request.period]
        for offset in range(14):
            day = start_day + timedelta(days=offset)
            if day.weekday() not in request.days:
                continue
            slots = [(h, m) for h in range(low, high) for m in (0, 30)]
            if request.clock:
                slots.insert(0, request.clock)  # the time they asked for comes first
            for hour, minute in slots:
                begin = datetime(day.year, day.month, day.day, hour, minute, tzinfo=timezone.utc)
                event = Event(begin, begin + timedelta(minutes=request.minutes))
                if self.free(event):
                    return event
        return None


def when(event: Event) -> str:
    return f"{event.start:%A %d %B %Y, %H:%M} to {event.end:%H:%M} UTC"


def to_ics(event: Event, summary: str) -> str:
    stamp = "%Y%m%dT%H%M%SZ"
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Mailwarden//EN", "BEGIN:VEVENT",
             f"UID:{uuid.uuid4()}@mailwarden", f"DTSTAMP:{datetime.now(timezone.utc):{stamp}}",
             f"DTSTART:{event.start:{stamp}}", f"DTEND:{event.end:{stamp}}", f"SUMMARY:{summary}",
             "STATUS:TENTATIVE", "END:VEVENT", "END:VCALENDAR", ""]
    return "\r\n".join(lines)
