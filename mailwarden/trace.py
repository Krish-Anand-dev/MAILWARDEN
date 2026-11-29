"""A hash-chained record of everything a run saw, decided and did.

Each line holds the hash of the line before it, so editing, removing or reordering
a line breaks the chain. Cutting lines off the end cannot be seen from the chain
alone; `verify` therefore also reports a trace that has no closing record.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .models import canonical_json

GENESIS = "0" * 64
RECORD_TYPES = (
    "run_started", "parsed", "reader_output", "planner_decision", "policy_decision",
    "tool_call", "tool_result", "verifier_result", "action", "approval_requested",
    "approval_resolved", "kill_switch", "run_finished",
)
_FIELDS = ("seq", "ts", "run_id", "type", "payload", "prev_hash")


def _hash(record: dict[str, Any]) -> str:
    body = canonical_json({name: record[name] for name in _FIELDS})
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


class TraceWriter:
    def __init__(self, path: Path | str, run_id: str, listener=None) -> None:
        self.path = Path(path)
        self.run_id = run_id
        self._listener = listener  # a live monitor can watch records as they happen
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists() and self.path.stat().st_size:
            raise FileExistsError(f"a trace already exists at {self.path.name}; runs never share one")
        self._seq = 0
        self.stop_recorded = False
        self._last = GENESIS

    def write(self, type_: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if type_ not in RECORD_TYPES:
            raise ValueError(f"unknown trace record type {type_!r}")
        with self._lock:
            record = {
                "seq": self._seq + 1,
                "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                "run_id": self.run_id,
                "type": type_,
                "payload": payload or {},
                "prev_hash": self._last,
            }
            record["hash"] = _hash(record)
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(canonical_json(record) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            self._seq, self._last = record["seq"], record["hash"]
            self.stop_recorded = self.stop_recorded or type_ == "kill_switch"
        if self._listener:
            try:
                self._listener(record)
            except Exception:  # a broken monitor must never stop or alter a run
                pass
        return record


def read_trace(path: Path | str) -> Iterator[dict[str, Any]]:
    with Path(path).open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                yield json.loads(line)


@dataclass(frozen=True)
class Verification:
    ok: bool
    records: int
    problem: str = ""
    complete: bool = False


def verify(path: Path | str) -> Verification:
    """Recompute the chain and say where it first breaks."""
    previous, count, last_type = GENESIS, 0, ""
    try:
        for record in read_trace(path):
            line = count + 1
            if not isinstance(record, dict) or any(name not in record for name in (*_FIELDS, "hash")):
                return Verification(False, count, f"line {line} is not a trace record")
            if record["seq"] != line:
                return Verification(False, count, f"line {line}: expected step {line}, found {record['seq']}")
            if record["prev_hash"] != previous:
                return Verification(False, count, f"line {line} does not follow the line before it")
            if _hash(record) != record["hash"]:
                return Verification(False, count, f"line {line} was changed after it was written")
            previous, count, last_type = record["hash"], line, record["type"]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        return Verification(False, count, f"line {count + 1} cannot be read: {type(error).__name__}")
    if not count:
        return Verification(False, 0, "the trace is empty")
    return Verification(True, count, complete=last_type == "run_finished")


def describe(record: dict[str, Any]) -> str:
    """One readable line for a timeline or a terminal."""
    payload = record.get("payload", {})
    parts = [str(payload[key]) for key in ("tool", "outcome", "status", "reason") if payload.get(key)]
    return f"{record['seq']:>3}  {record['ts'][11:23]}  {record['type']:<18} {'  '.join(parts)}".rstrip()
