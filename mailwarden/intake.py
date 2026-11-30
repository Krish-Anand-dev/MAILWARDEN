"""A second way in: text messages forwarded to the agent.

A forwarded message becomes a .txt file in the inbox and is investigated like mail.
The web intake accepts the WhatsApp Cloud API message format, or {"text": "..."},
only with a valid HMAC-SHA256 signature. Phone numbers and names are not stored,
and nothing is ever sent back.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

MAX_BODY = 64 * 1024
MAX_MESSAGES = 10


def signature_ok(secret: str, body: bytes, header: str) -> bool:
    if not secret:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), header.encode("utf-8", errors="replace"))


def texts_from(body: bytes) -> list[str]:
    """The message texts in a request. Anything unexpected yields nothing."""
    try:
        payload = json.loads(body.decode("utf-8"))
        if isinstance(payload.get("text"), str):
            found = [payload["text"]]
        else:
            found = [message["text"]["body"]
                     for entry in payload.get("entry", [])
                     for change in entry.get("changes", [])
                     for message in change.get("value", {}).get("messages", [])
                     if message.get("type") == "text"]
    except (ValueError, AttributeError, KeyError, TypeError):
        return []
    return [text for text in found if isinstance(text, str) and text.strip()][:MAX_MESSAGES]


def deliver(text: str, mail_dir: Path | str) -> str:
    """Put a forwarded message in the inbox. The file name comes from its content only."""
    data = text.encode("utf-8", errors="replace")[:MAX_BODY]
    inbox = Path(mail_dir) / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    name = f"forwarded-{hashlib.sha256(data).hexdigest()[:16]}.txt"
    (inbox / name).write_bytes(data)
    return name
