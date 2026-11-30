"""Turn raw message bytes into fields. No AI here, and nothing is fetched or run.

Broken input never raises: what could not be read is listed in `problems`, and a
check that lacks its input reports "unavailable" rather than "clean".
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from email.header import decode_header
from email.message import Message
from email.utils import getaddresses, parsedate_to_datetime

from ..text import INVISIBLE, strip_invisible
from .filetype import detect
from .html import read_html

MAX_BYTES = 25 * 1024 * 1024
MAX_PARTS = 100
MAX_TEXT = 200_000
MAX_URLS = 200

_URL = re.compile(r"(?:h(?:tt|xx)ps?://|www\.)[^\s<>\"'`]+", re.I)


@dataclass(frozen=True)
class Url:
    address: str
    text: str = ""  # the words a person sees, for a link
    source: str = "text"  # text | link | form | hidden


@dataclass(frozen=True)
class Attachment:
    id: str
    filename: str
    declared_type: str
    true_type: str
    size: int
    sha256: str
    data: bytes = field(repr=False, default=b"")


@dataclass
class ParsedMessage:
    id: str
    sha256: str
    size: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    from_name: str = ""
    from_address: str = ""
    reply_to: str = ""
    return_path: str = ""
    recipients: list[str] = field(default_factory=list)
    subject: str = ""
    date: str = ""
    text: str = ""  # what a person sees
    hidden_text: str = ""  # what is in the message but not shown
    invisible_characters: int = 0
    urls: list[Url] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    source: str = "email"  # email | forwarded

    def all_headers(self, name: str) -> list[str]:
        wanted = name.lower()
        return [value for key, value in self.headers if key.lower() == wanted]


def _decode(raw: bytes, charset: str | None, problems: list[str]) -> str:
    try:
        return raw.decode(charset or "utf-8")
    except (LookupError, UnicodeError, ValueError):
        problems.append(f"text is not valid {str(charset or 'utf-8')[:30]}; read as Windows-1252")
        return raw.decode("cp1252", errors="replace")


def _header_text(value: object, problems: list[str]) -> str:
    try:
        pieces = decode_header(str(value))
        text = "".join(_decode(p, c, problems) if isinstance(p, bytes) else p for p, c in pieces)
    except Exception:  # the standard library raises several types on malformed headers
        problems.append("a header could not be decoded")
        text = str(value)
    text = text.encode("utf-8", errors="replace").decode("utf-8")
    return " ".join(text.split())[:2000]


def _address(value: str) -> tuple[str, str]:
    try:
        pairs = getaddresses([value])
    except Exception:
        return "", ""
    for name, address in pairs:
        if "@" in address:
            return name, address.lower()
    found = re.search(r"[^\s<>\"']+@[^\s<>\"',;]+", value)
    return (pairs[0][0] if pairs else ""), (found.group(0).lower() if found else "")


def normalise_url(address: str) -> str:
    """Undo defanging such as hxxp and [.] and drop trailing punctuation."""
    cleaned = strip_invisible(address).replace("[.]", ".").replace("(.)", ".").strip()
    cleaned = re.sub(r"^hxxp", "http", cleaned, flags=re.I).rstrip(".,;:!?)]}>")
    return "http://" + cleaned if cleaned.lower().startswith("www.") else cleaned


def find_urls(text: str) -> list[str]:
    defanged = text.replace("[.]", ".").replace("(.)", ".")
    return [normalise_url(match) for match in _URL.findall(strip_invisible(defanged))]


def parse_forwarded(raw: bytes) -> ParsedMessage:
    """A forwarded text message: words and links, with no sender headers to check."""
    digest = hashlib.sha256(raw).hexdigest()
    parsed = ParsedMessage(id=f"m_{digest[:16]}", sha256=digest, size=len(raw), source="forwarded")
    if len(raw) > MAX_TEXT:
        parsed.problems.append("the text was very long and was cut")
    body = _decode(raw[:MAX_TEXT], "utf-8", parsed.problems).replace("\x00", "")
    parsed.invisible_characters = len(INVISIBLE.findall(body))
    parsed.text = strip_invisible(body).strip()
    if not parsed.text:
        parsed.problems.append("no readable text")
    parsed.urls = [Url(address) for address in dict.fromkeys(find_urls(body))][:MAX_URLS]
    return parsed


def parse_message(raw: bytes) -> ParsedMessage:
    digest = hashlib.sha256(raw).hexdigest()
    parsed = ParsedMessage(id=f"m_{digest[:16]}", sha256=digest, size=len(raw))
    problems = parsed.problems
    if len(raw) > MAX_BYTES:
        problems.append("larger than 25 MB; only the start was read")
        raw = raw[:MAX_BYTES]
    if not raw.strip():
        problems.append("the message is empty")
        return parsed
    try:
        message = message_from_bytes(raw, policy=policy.compat32)
        parts = list(message.walk())
    except Exception as error:  # includes RecursionError on absurd nesting
        problems.append(f"the message structure cannot be read: {type(error).__name__}")
        return parsed

    parsed.headers = [(str(name)[:100], _header_text(value, problems)) for name, value in message.items()][:500]
    if not parsed.headers:
        problems.append("no headers found")
    first = lambda name: (parsed.all_headers(name) or [""])[0]  # noqa: E731
    parsed.from_name, parsed.from_address = _address(first("From"))
    parsed.reply_to = _address(first("Reply-To"))[1]
    parsed.return_path = _address(first("Return-Path"))[1]
    parsed.subject = first("Subject")
    if len(parsed.all_headers("From")) > 1:
        problems.append("more than one From header")
    try:
        everyone = getaddresses(parsed.all_headers("To") + parsed.all_headers("Cc"))
        parsed.recipients = [address.lower() for _, address in everyone if "@" in address][:50]
    except Exception:
        problems.append("the recipient list cannot be read")
    try:
        parsed.date = parsedate_to_datetime(first("Date")).isoformat()
    except Exception:
        problems.append("missing or invalid date")

    for part in message.defects:
        problems.append(f"structure problem: {type(part).__name__}")
    if len(parts) > MAX_PARTS:
        problems.append("too many parts; the rest were skipped")
    plain, shown, hidden, links, forms = [], [], [], [], []
    for part in parts[:MAX_PARTS]:
        _read_part(part, parsed, plain, shown, hidden, links, forms)

    visible = "\n".join(plain) if any(p.strip() for p in plain) else "\n".join(shown)
    everything = visible + "\n".join(hidden) + parsed.subject + parsed.from_name
    parsed.invisible_characters = len(INVISIBLE.findall(everything))
    if len(visible) > MAX_TEXT:
        problems.append("the text was very long and was cut")
    parsed.text = strip_invisible(visible)[:MAX_TEXT]
    parsed.hidden_text = strip_invisible("\n".join(hidden))[:MAX_TEXT]
    if not parsed.text.strip() and not parsed.attachments:
        problems.append("no readable text")

    urls = [Url(normalise_url(address), words[:300], "link") for address, words in links]
    urls += [Url(normalise_url(address), "", "form") for address in forms]
    known = {url.address for url in urls}
    known.update(found for _, words in links for found in find_urls(words))
    for source, body in (("text", "\n".join(plain + shown)), ("hidden", parsed.hidden_text)):
        for address in find_urls(body):
            if address not in known:
                known.add(address)
                urls.append(Url(address, "", source))
    if len(urls) > MAX_URLS:
        problems.append("very many links; only the first were kept")
    parsed.urls = [url for url in urls if url.address][:MAX_URLS]
    parsed.problems = list(dict.fromkeys(problems))
    return parsed


def _read_part(part: Message, parsed: ParsedMessage, plain, shown, hidden, links, forms) -> None:
    try:
        if part.is_multipart():
            return
        kind = part.get_content_type()
        name = part.get_filename()
        attached = str(part.get("Content-Disposition", "")).lower().startswith("attachment")
        payload = part.get_payload(decode=True) or b""
        if any(type(d).__name__.startswith("InvalidBase64") for d in part.defects):
            parsed.problems.append("an encoded part is damaged")
        if not attached and not name and kind in ("text/plain", "text/html"):
            body = _decode(payload, part.get_content_charset(), parsed.problems)
            if "\x00" in body:
                parsed.problems.append("the text contains null bytes")
                body = body.replace("\x00", "")
            if kind == "text/plain":
                plain.append(body)
                return
            page = read_html(body)
            shown.append(page.visible)
            hidden.extend(page.hidden)
            links.extend(page.links)
            forms.extend(page.forms)
            return
        if kind.startswith("multipart/"):
            parsed.problems.append("a section is missing its boundary")
            return
        digest = hashlib.sha256(payload).hexdigest()
        parsed.attachments.append(Attachment(
            id=f"a{len(parsed.attachments) + 1}",
            filename=_header_text(name, parsed.problems) if name else "unnamed",
            declared_type=kind, true_type=detect(payload), size=len(payload), sha256=digest, data=payload))
    except Exception as error:  # one bad part must not hide the others
        parsed.problems.append(f"a part could not be read: {type(error).__name__}")
