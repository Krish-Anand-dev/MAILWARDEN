"""Is the sender who they appear to be?"""

from __future__ import annotations

import re
import tomllib
import unicodedata
from functools import lru_cache
from pathlib import Path

from ..mail.parse import ParsedMessage
from ..models import Evidence, ToolResult
from ..text import domain_of, registrable_domain, safe_token

# Characters that look like a Latin letter: digits, then Cyrillic and Greek letters.
_ALIKE = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "а": "a", "е": "e", "о": "o",
                        "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
                        "ο": "o", "α": "a"})
_FREE_MAIL = {"gmail.com", "outlook.com", "yahoo.com", "hotmail.com", "proton.me", "protonmail.com", "icloud.com"}


@lru_cache(maxsize=1)
def brands() -> dict[str, list[str]]:
    return tomllib.loads(Path(__file__).with_name("brands.toml").read_text(encoding="utf-8"))["brands"]


def _unicode_host(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        return host


def skeleton(label: str) -> str:
    """What a name looks like at a glance."""
    plain = unicodedata.normalize("NFKC", label.lower()).translate(_ALIKE)
    return plain.replace("rn", "m").replace("vv", "w").replace("-", "")


def one_edit_apart(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        differ = [i for i in range(len(a)) if a[i] != b[i]]
        swapped = len(differ) == 2 and differ[1] == differ[0] + 1 and a[differ[0]] == b[differ[1]] and a[differ[1]] == b[differ[0]]
        return len(differ) == 1 or swapped
    short, long = sorted((a, b), key=len)
    return any(long[:i] + long[i + 1:] == short for i in range(len(long)))


def imitates(host: str, protected: dict[str, list[str]]) -> tuple[str, str] | None:
    """(name, how) if `host` looks like a protected name but is not one of its domains."""
    domain = registrable_domain(_unicode_host(host))
    if not domain or any(registrable_domain(host) in domains for domains in protected.values()):
        return None
    label = domain.split(".")[0]
    look = skeleton(label)
    for name, domains in protected.items():
        if look == skeleton(name):
            return name, "same look" if label != name else "same name, different ending"
        if len(name) >= 5 and one_edit_apart(look, skeleton(name)):
            return name, "one letter different"
        words = [skeleton(word) for word in re.split(r"[-.]", domain)]
        if len(name) >= 5 and skeleton(name) in words:
            return name, "name inside another domain"
    return None


def inspect_sender(message: ParsedMessage) -> ToolResult:
    host = domain_of(message.from_address)
    if not host:
        note = Evidence("sender.address", "observed", "sender", "No readable sender address", status="unavailable")
        return ToolResult("ok", {"domain": "unknown", "flags": []}, [note])
    evidence: list[Evidence] = []

    def flag(key: str, title: str, detail: str, weight: str = "strong") -> None:
        evidence.append(Evidence(f"sender.{key}", "observed", "sender", title, detail,
                                 direction="raises_risk", weight=weight, source="headers"))

    shown_domain = safe_token(host)
    # The recipient's own domain is protected too: a near copy of it is a classic fraud.
    protected = dict(brands())
    for address in message.recipients:
        own = registrable_domain(domain_of(address))
        if own and own not in _FREE_MAIL:
            protected.setdefault(own.split(".")[0], []).append(own)
    match = imitates(host, protected)
    if match:
        flag("lookalike", "Domain imitates a known name", f"{shown_domain} resembles {safe_token(match[0])} ({match[1]})",
             "weak" if match[1] == "same name, different ending" else "strong")
    if "xn--" in host or not host.isascii():
        flag("unicode", "Domain uses non-Latin characters", shown_domain, "weak")

    name = skeleton(re.sub(r"[^\w-]", "", message.from_name))
    for brand, domains in brands().items():
        if skeleton(brand) in name and registrable_domain(host) not in domains and not match:
            flag("display_name", "Display name claims a brand the address does not belong to",
                 f"name mentions {brand}, address is at {shown_domain}")
            break
    shown_address = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", message.from_name)
    if shown_address and registrable_domain(shown_address.group(1)) != registrable_domain(host):
        flag("name_address", "Display name shows a different address", f"actually sent from {shown_domain}")
    reply = domain_of(message.reply_to)
    if reply and registrable_domain(reply) != registrable_domain(host):
        flag("reply_to", "Replies go to a different domain", f"{safe_token(reply)} instead of {shown_domain}", "weak")
    return ToolResult("ok", {"domain": shown_domain, "flags": [item.id for item in evidence]}, evidence)
