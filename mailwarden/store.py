"""Small durable state in SQLite: actions carried out, undo records, approvals and handled mail."""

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
CREATE TABLE IF NOT EXISTS undo (
  token TEXT PRIMARY KEY, key TEXT NOT NULL, tool TEXT NOT NULL, args TEXT NOT NULL,
  how TEXT NOT NULL, at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS spend (
  day TEXT PRIMARY KEY, usd REAL NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (
  id INTEGER PRIMARY KEY CHECK (id = 1), email TEXT NOT NULL UNIQUE, salt BLOB NOT NULL, digest BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS local_owner (
  id INTEGER PRIMARY KEY CHECK (id = 1), salt BLOB NOT NULL, digest BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, status TEXT NOT NULL, at TEXT NOT NULL);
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

    def local_owner(self) -> tuple[bytes, bytes] | None:
        with self._db() as db:
            row = db.execute("SELECT salt, digest FROM local_owner WHERE id = 1").fetchone()
        return (row["salt"], row["digest"]) if row else None

    def account(self) -> tuple[str, bytes, bytes] | None:
        with self._db() as db:
            row = db.execute("SELECT email, salt, digest FROM accounts WHERE id = 1").fetchone()
        return (row["email"], row["salt"], row["digest"]) if row else None

    def register_account(self, email: str, salt: bytes, digest: bytes) -> bool:
        with self._db() as db:
            return db.execute("INSERT OR IGNORE INTO accounts VALUES (1, ?, ?, ?)",
                              (email, salt, digest)).rowcount == 1

    # Actions already carried out.
    def get(self, key: str) -> dict[str, Any] | None:
        with self._db() as db:
            row = db.execute("SELECT result FROM applied WHERE key = ?", (key,)).fetchone()
        return json.loads(row["result"]) if row else None

    def record(self, key: str, result: dict[str, Any]) -> None:
        with self._db() as db:
            db.execute("INSERT OR IGNORE INTO applied VALUES (?, ?, ?)",
                       (key, canonical_json(result), _now().isoformat()))

    # Undo.
    def save_undo(self, token: str, key: str, tool: str, args: dict, how: str) -> None:
        with self._db() as db:
            db.execute("INSERT OR IGNORE INTO undo (token, key, tool, args, how, at) VALUES (?, ?, ?, ?, ?, ?)",
                       (token, key, tool, canonical_json(args), how, _now().isoformat()))

    def undo_entry(self, token: str) -> dict[str, Any] | None:
        with self._db() as db:
            row = db.execute("SELECT * FROM undo WHERE token = ?", (token,)).fetchone()
        return {**dict(row), "args": json.loads(row["args"])} if row else None

    def undo_entries(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT * FROM undo WHERE used = 0 ORDER BY at").fetchall()
        return [{**dict(row), "args": json.loads(row["args"])} for row in rows]

    def mark_undone(self, token: str) -> None:
        """Mark an undo as used and allow the same action to be taken again later."""
        with self._db() as db:
            db.execute("DELETE FROM applied WHERE key IN (SELECT key FROM undo WHERE token = ?)", (token,))
            db.execute("UPDATE undo SET used = 1 WHERE token = ?", (token,))

    # Spending, so the daily limit holds across runs and restarts.
    def spent_today(self) -> float:
        with self._db() as db:
            row = db.execute("SELECT usd FROM spend WHERE day = ?", (_now().date().isoformat(),)).fetchone()
        return row["usd"] if row else 0.0

    def add_spend(self, usd: float) -> None:
        with self._db() as db:
            db.execute("INSERT INTO spend VALUES (?, ?) ON CONFLICT(day) DO UPDATE SET usd = usd + excluded.usd",
                       (_now().date().isoformat(), usd))

    # Messages handled.
    def begin_message(self, message_id: str, run_id: str) -> bool:
        """False if this message is already finished. One cut off part way is taken up again."""
        with self._db() as db:
            row = db.execute("SELECT status FROM messages WHERE id = ?", (message_id,)).fetchone()
            if row and row["status"] != "processing":
                return False
            db.execute("INSERT OR REPLACE INTO messages VALUES (?, ?, 'processing', ?)",
                       (message_id, run_id, _now().isoformat()))
            return True

    def finish_message(self, message_id: str, status: str) -> None:
        with self._db() as db:
            db.execute("UPDATE messages SET status = ?, at = ? WHERE id = ?",
                       (status, _now().isoformat(), message_id))

    def reopen_message(self, message_id: str) -> None:
        with self._db() as db:
            db.execute("DELETE FROM messages WHERE id = ?", (message_id,))

    def message_run(self, message_id: str) -> dict[str, str] | None:
        with self._db() as db:
            row = db.execute("SELECT status, run_id FROM messages WHERE id = ?", (message_id,)).fetchone()
        return dict(row) if row else None

    def message_status(self, message_id: str) -> str | None:
        run = self.message_run(message_id)
        return run["status"] if run else None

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
