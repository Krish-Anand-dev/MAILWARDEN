"""Small durable state: actions already carried out, and the approval queue (SQLite)."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from .models import canonical_json

_SCHEMA = """
CREATE TABLE IF NOT EXISTS applied (
  key TEXT PRIMARY KEY, result TEXT NOT NULL, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (
  id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, tool TEXT NOT NULL,
  args TEXT NOT NULL, evidence TEXT NOT NULL, key TEXT NOT NULL, status TEXT NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, resolved_at TEXT, note TEXT);
"""
# pending -> approved -> executed | blocked; pending -> rejected | expired
_MOVES = {
    ("pending", "approved"), ("pending", "rejected"), ("pending", "expired"),
    ("approved", "executed"), ("approved", "blocked"),
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Store:
    def __init__(self, state_dir: Path | str) -> None:
        self.path = Path(state_dir) / "state.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript(_SCHEMA)

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    # Actions already carried out.
    def get(self, key: str) -> dict[str, Any] | None:
        with self._db() as db:
            row = db.execute("SELECT result FROM applied WHERE key = ?", (key,)).fetchone()
        return json.loads(row["result"]) if row else None

    def record(self, key: str, result: dict[str, Any]) -> None:
        with self._db() as db:
            db.execute("INSERT OR IGNORE INTO applied VALUES (?, ?, ?)",
                       (key, canonical_json(result), _now().isoformat()))

    # Approval queue.
    def request(self, run_id: str, tool: str, args: dict, evidence: list[dict], key: str, hours: int) -> int:
        """Queue an action once; asking again returns the entry already waiting."""
        with self._db() as db:
            row = db.execute("SELECT id FROM approvals WHERE key = ? AND status IN ('pending','approved')",
                             (key,)).fetchone()
            if row:
                return row["id"]
            cursor = db.execute(
                "INSERT INTO approvals (run_id, tool, args, evidence, key, status, created_at, expires_at)"
                " VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)",
                (run_id, tool, canonical_json(args), canonical_json(evidence), key,
                 _now().isoformat(), (_now() + timedelta(hours=hours)).isoformat()))
            return cursor.lastrowid

    def approval(self, approval_id: int) -> dict[str, Any] | None:
        self.expire()
        with self._db() as db:
            row = db.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        return self._entry(row) if row else None

    def approvals(self, status: str | None = None) -> list[dict[str, Any]]:
        self.expire()
        query, values = "SELECT * FROM approvals", ()
        if status:
            query, values = query + " WHERE status = ?", (status,)
        with self._db() as db:
            rows = db.execute(query + " ORDER BY id", values).fetchall()
        return [self._entry(row) for row in rows]

    def move(self, approval_id: int, old: str, new: str, note: str = "") -> bool:
        """Change status only if it is still `old`, so an action cannot be approved twice."""
        if (old, new) not in _MOVES:
            raise ValueError(f"an approval cannot go from {old} to {new}")
        with self._db() as db:
            cursor = db.execute(
                "UPDATE approvals SET status = ?, resolved_at = ?, note = ? WHERE id = ? AND status = ?",
                (new, _now().isoformat(), note, approval_id, old))
            return cursor.rowcount == 1

    def expire(self) -> int:
        """Unanswered requests lapse. They stay visible and never run on their own."""
        with self._db() as db:
            cursor = db.execute(
                "UPDATE approvals SET status = 'expired', resolved_at = ? "
                "WHERE status = 'pending' AND expires_at <= ?",
                (_now().isoformat(), _now().isoformat()))
            return cursor.rowcount

    @staticmethod
    def _entry(row: sqlite3.Row) -> dict[str, Any]:
        entry = dict(row)
        entry["args"] = json.loads(entry["args"])
        entry["evidence"] = json.loads(entry["evidence"])
        return entry
