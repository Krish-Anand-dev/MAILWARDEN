"""What the agent remembers: indicators it has seen, and which of them are known to be bad.

An indicator becomes bad only from solid evidence in a dangerous message, or from a
threat feed. It always expires, can only raise risk, and is forgotten if a person
undoes the quarantine that produced it. Well-known and the owner's own domains are
never listed. When something turns bad, past mail that carried it is checked again.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator
from urllib.parse import urlsplit

from .checks.sender import brands
from .text import registrable_domain, safe_token

OWN_DAYS, FEED_DAYS, MAX_DAYS = 30, 7, 90
MAX_FEED_BYTES, MAX_FEED_ITEMS = 2 * 1024 * 1024, 5000
SHARED = {"gmail.com", "outlook.com", "yahoo.com", "hotmail.com", "proton.me", "protonmail.com", "icloud.com",
          "bit.ly", "t.co", "tinyurl.com"}
_VALID = {
    "domain": re.compile(r"^(?=.{3,253}$)(?:[a-z0-9_-]+\.)+[a-z0-9-]{2,}$"),
    "ip": re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]{3,39}$"),
    "sha256": re.compile(r"^[0-9a-f]{64}$"),
}
_PRIVATE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
_STIX = re.compile(r"(domain-name|ipv4-addr|ipv6-addr|url|file):(?:value|hashes\.'SHA-256')\s*=\s*'([^']{3,2000})'")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sightings (
  kind TEXT NOT NULL, value TEXT NOT NULL, message_id TEXT NOT NULL, verdict TEXT NOT NULL, at TEXT NOT NULL,
  PRIMARY KEY (kind, value, message_id));
CREATE TABLE IF NOT EXISTS bad (
  kind TEXT NOT NULL, value TEXT NOT NULL, source TEXT NOT NULL, message_id TEXT NOT NULL DEFAULT '',
  expires TEXT NOT NULL, PRIMARY KEY (kind, value, source, message_id));
CREATE TABLE IF NOT EXISTS rechecked (
  message_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (message_id, kind, value));
"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def normalise(kind: str, value: str) -> tuple[str, str] | None:
    """A clean (kind, value), or None if it must not be listed."""
    value = str(value).strip().lower().rstrip(".")
    if kind == "url":
        try:
            host = urlsplit(value.replace("hxxp", "http")).hostname or ""
        except ValueError:
            return None
        value = host.rstrip(".")
        kind = "ip" if _VALID["ip"].match(value) else "domain"
    if kind not in _VALID or not _VALID[kind].match(value):
        return None
    if kind == "ip":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        # Addresses inside someone's own network identify nobody.
        if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified                 or any(address in network for network in _PRIVATE):
            return None
    if kind == "domain":
        well_known = {domain for domains in brands().values() for domain in domains}
        if registrable_domain(value) in well_known | SHARED:
            return None
    return kind, value


def read_feed(path: Path) -> list[tuple[str, str, datetime]]:
    """Indicators from a simple JSON list or a STIX 2.1 bundle. Only values are read, never prose."""
    if path.stat().st_size > MAX_FEED_BYTES:
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        entries = []
        if isinstance(raw, dict) and raw.get("type") == "bundle":
            for item in raw.get("objects", []):
                if isinstance(item, dict) and item.get("type") == "indicator":
                    for stix_kind, value in _STIX.findall(str(item.get("pattern", ""))):
                        kind = {"domain-name": "domain", "ipv4-addr": "ip", "ipv6-addr": "ip",
                                "url": "url", "file": "sha256"}[stix_kind]
                        entries.append((kind, value, item.get("valid_until")))
        else:
            for item in raw.get("indicators", []):
                if isinstance(item, dict):
                    entries.append((str(item.get("type", "")), str(item.get("value", "")), item.get("expires")))
    except (OSError, ValueError, AttributeError, TypeError):
        return []
    found = []
    for kind, value, until in entries[:MAX_FEED_ITEMS]:
        clean = normalise(kind, value)
        if not clean:
            continue
        try:
            expires = datetime.fromisoformat(str(until).replace("Z", "+00:00")) if until else _now() + timedelta(days=FEED_DAYS)
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        found.append((*clean, min(expires, _now() + timedelta(days=MAX_DAYS))))
    return found


class Memory:
    def __init__(self, state_dir: Path | str) -> None:
        self.path = Path(state_dir) / "memory.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript(_SCHEMA)

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def load_feeds(self, folder: Path | str) -> int:
        """Read every feed file. Returns how many indicators are new."""
        folder, added = Path(folder), 0
        if not folder.is_dir():
            return 0
        for path in sorted(folder.glob("*.json")):
            for kind, value, expires in read_feed(path):
                if expires <= _now():
                    continue
                with self._db() as db:
                    added += db.execute("INSERT OR IGNORE INTO bad VALUES (?, ?, ?, '', ?)",
                                        (kind, value, f"feed:{safe_token(path.name, 60)}", expires.isoformat())).rowcount
        return added

    def lookup(self, indicators: list[tuple[str, str]], message_id: str) -> dict:
        """Which of these are known bad (from elsewhere), and which were seen in other mail."""
        bad, seen = [], []
        with self._db() as db:
            for kind, value in indicators:
                row = db.execute("SELECT source FROM bad WHERE kind = ? AND value = ? AND message_id != ?"
                                 " AND expires > ? LIMIT 1", (kind, value, message_id, _now().isoformat())).fetchone()
                if row:
                    bad.append((kind, value, row[0]))
                count = db.execute("SELECT COUNT(*) FROM sightings WHERE kind = ? AND value = ? AND message_id != ?",
                                   (kind, value, message_id)).fetchone()[0]
                if count:
                    seen.append((kind, value, count))
        return {"bad": bad, "seen": seen}

    def remember(self, message_id: str, verdict: str, indicators: list, proven_bad: list) -> None:
        with self._db() as db:
            for kind, value in indicators:
                db.execute("INSERT OR REPLACE INTO sightings VALUES (?, ?, ?, ?, ?)",
                           (kind, value, message_id, verdict, _now().isoformat()))
            for kind, value in proven_bad:
                db.execute("INSERT OR REPLACE INTO bad VALUES (?, ?, 'dangerous_mail', ?, ?)",
                           (kind, value, message_id, (_now() + timedelta(days=OWN_DAYS)).isoformat()))

    def to_recheck(self) -> list[tuple[str, str, str]]:
        """(message, kind, value): past mail not judged dangerous that carries something now bad."""
        with self._db() as db:
            return db.execute(
                "SELECT s.message_id, s.kind, s.value FROM sightings s JOIN bad b"
                " ON s.kind = b.kind AND s.value = b.value AND s.message_id != b.message_id"
                " LEFT JOIN rechecked r ON r.message_id = s.message_id AND r.kind = s.kind AND r.value = s.value"
                " WHERE s.verdict != 'dangerous' AND b.expires > ? AND r.message_id IS NULL"
                " GROUP BY s.message_id, s.kind, s.value", (_now().isoformat(),)).fetchall()

    def mark_rechecked(self, message_id: str, kind: str, value: str) -> None:
        with self._db() as db:
            db.execute("INSERT OR IGNORE INTO rechecked VALUES (?, ?, ?)", (message_id, kind, value))

    def forget(self, message_id: str) -> None:
        """A person said this message was fine: drop what it taught, and do not re-check it."""
        with self._db() as db:
            db.execute("DELETE FROM bad WHERE message_id = ?", (message_id,))
            db.execute("INSERT OR IGNORE INTO rechecked SELECT message_id, kind, value FROM sightings"
                       " WHERE message_id = ?", (message_id,))
