"""Collect the indicators worth looking up or remembering."""

from __future__ import annotations

from urllib.parse import urlsplit

from ..mail.parse import ParsedMessage
from ..models import ToolResult
from ..text import domain_of, safe_token
from .auth import public_ips


def indicators(message: ParsedMessage) -> dict[str, list[str]]:
    domains, urls = [], []
    for address in (message.from_address, message.reply_to, message.return_path):
        if domain_of(address):
            domains.append(domain_of(address))
    for url in message.urls:
        try:
            parts = urlsplit(url.address)
            host = (parts.hostname or "").lower()
        except ValueError:
            continue
        if parts.scheme in ("http", "https") and host:
            urls.append(url.address)
            if not public_ips(host) and "." in host:
                domains.append(host)
    # Only addresses before each "by": the sending side of every hop.
    ips = [ip for line in message.all_headers("Received") for ip in public_ips(line.split(" by ")[0])]
    ips += [ip for url in urls for ip in public_ips(urlsplit(url).hostname or "")]
    unique = lambda items: list(dict.fromkeys(items))[:50]  # noqa: E731
    return {"ips": unique(ips), "domains": unique(domains), "urls": unique(urls),
            "hashes": unique(a.sha256 for a in message.attachments)}


def extract_iocs(message: ParsedMessage) -> ToolResult:
    found = indicators(message)
    # Full URLs can carry personal tokens, so only their number leaves this check.
    return ToolResult("ok", {"ips": found["ips"], "domains": [safe_token(d, 253) for d in found["domains"]],
                             "url_count": len(found["urls"]), "hashes": found["hashes"]})
