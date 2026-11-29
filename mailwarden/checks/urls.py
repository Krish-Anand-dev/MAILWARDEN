"""What the links would do. They are only read as text: none is ever opened."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, urlsplit

from ..mail.parse import ParsedMessage, Url
from ..models import Evidence, ToolResult
from ..text import registrable_domain, safe_token
from .sender import brands, imitates

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at"}
_REDIRECT = {"url", "redirect", "redirect_url", "next", "continue", "target", "dest", "destination", "goto"}
_SHOWN_HOST = re.compile(r"^(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})(?:[/:?#].*)?$", re.I)
_LOOKS_LIKE_ADDRESS = re.compile(
    r"^(?:https?://|www\.)|\.(?:com|net|org|edu|gov|in|io|co|uk|de|fr|info|biz|app|bank|example|test)(?:[/:?#]|$)", re.I)

# finding -> (title, weight)
FINDINGS = {
    "mismatch": ("Link text shows one site but goes to another", "strong"),
    "lookalike": ("Link domain imitates a known name", "strong"),
    "credentials": ("Link hides its real destination behind a user name", "strong"),
    "ip_host": ("Link goes to a bare IP address", "strong"),
    "form": ("The message contains a form that sends data away", "strong"),
    "script": ("Link runs code or embeds data", "strong"),
    "shortener": ("Link uses a shortener", "weak"),
    "punycode": ("Link domain uses disguised characters", "weak"),
    "redirect": ("Link forwards to another address", "weak"),
}


def analyse(url: Url) -> tuple[str, list[str]]:
    """(host, findings) for one address."""
    try:
        parts = urlsplit(url.address)
        scheme, host = parts.scheme.lower(), (parts.hostname or "").lower()
        has_user = parts.username is not None
    except ValueError:
        return "", []
    if scheme in ("javascript", "data", "file", "vbscript"):
        return "", ["script"]
    if scheme not in ("http", "https") or not host:
        return "", []
    found = []
    words = url.text.strip()
    shown = _SHOWN_HOST.match(words) if _LOOKS_LIKE_ADDRESS.search(words) else None
    if shown and registrable_domain(shown.group(1)) != registrable_domain(host):
        found.append("mismatch")
    if has_user:
        found.append("credentials")
    try:
        ipaddress.ip_address(host)
        found.append("ip_host")
    except ValueError:
        if imitates(host, brands()):
            found.append("lookalike")
    if "xn--" in host or not host.isascii():
        found.append("punycode")
    if registrable_domain(host) in SHORTENERS:
        found.append("shortener")
    if any(key.lower() in _REDIRECT and re.match(r"(?i)(https?:)?//", value) for key, value in parse_qsl(parts.query)):
        found.append("redirect")
    if url.source == "form":
        found.append("form")
    return host, found


def inspect_urls(message: ParsedMessage) -> ToolResult:
    hits: dict[str, list[str]] = {}
    hosts = []
    for url in message.urls:
        host, found = analyse(url)
        if host:
            hosts.append(host)
        for name in found:
            hits.setdefault(name, []).append(host or "no host")
    evidence = [
        Evidence(f"url.{name}", "observed", "links", FINDINGS[name][0],
                 ", ".join(safe_token(h) for h in list(dict.fromkeys(where))[:3]) + f" ({len(where)} link(s))",
                 direction="raises_risk", weight=FINDINGS[name][1], source="message_links")
        for name, where in hits.items()
    ]
    if not evidence:
        title = "No risky link patterns" if message.urls else "No links"
        evidence = [Evidence("url.none", "observed", "links", title, status="absent", source="message_links")]
    unique = list(dict.fromkeys(hosts))
    return ToolResult("ok", {"links": len(message.urls), "hosts": [safe_token(h) for h in unique[:20]],
                             "findings": sorted(hits)}, evidence)
