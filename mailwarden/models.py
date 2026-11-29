"""The shapes every module exchanges: evidence, tool calls, decisions and results."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

EVIDENCE_KINDS = ("observed", "reputation", "ai_inferred")
EVIDENCE_STATUSES = ("present", "absent", "unavailable")
DIRECTIONS = ("raises_risk", "lowers_risk", "neutral")
WEIGHTS = ("strong", "weak")
STAGES = ("reading", "planning", "acting")
REQUESTERS = ("planner", "scheduler", "operator")


def canonical_json(value: Any) -> str:
    """One stable text form of a value, used for hashes and keys."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _require(name: str, value: str, allowed: tuple[str, ...]) -> None:
    if value not in allowed:
        raise ValueError(f"{name} must be one of {', '.join(allowed)}; got {value!r}")


@dataclass(frozen=True)
class Evidence:
    """One fact a check established. A claim in a report must point at these ids."""

    id: str
    kind: str
    section: str
    title: str
    detail: str = ""
    status: str = "present"
    direction: str = "neutral"
    weight: str = "weak"
    source: str = ""

    def __post_init__(self) -> None:
        _require("kind", self.kind, EVIDENCE_KINDS)
        _require("status", self.status, EVIDENCE_STATUSES)
        _require("direction", self.direction, DIRECTIONS)
        _require("weight", self.weight, WEIGHTS)
        if not self.id:
            raise ValueError("evidence needs an id")

    @property
    def is_solid(self) -> bool:
        """Seen directly or reported by a reputation source, and actually present."""
        return self.status == "present" and self.kind in ("observed", "reputation")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ToolCall:
    run_id: str
    step: int
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    requested_by: str = "planner"

    def __post_init__(self) -> None:
        _require("requested_by", self.requested_by, REQUESTERS)

    @property
    def idempotency_key(self) -> str:
        """The same action gets the same key, even in a restarted run.

        The evidence cited for it is left out: new reasons do not make it a new action.
        """
        what = {name: value for name, value in self.args.items() if name != "evidence_ids"}
        body = canonical_json({"tool": self.tool, "args": what})
        return hashlib.sha256(body.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "idempotency_key": self.idempotency_key}


@dataclass(frozen=True)
class Decision:
    outcome: str  # allow | queue | deny | cancel | replay
    rule_id: str
    reason: str
    violation: bool = False  # the caller asked for something that is never allowed

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ToolResult:
    status: str  # ok | degraded | error | cancelled | queued | denied
    data: dict[str, Any] = field(default_factory=dict)
    evidence: list[Evidence] = field(default_factory=list)
    undo: dict[str, str] | None = None
    cost_usd: float = 0.0
    duration_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "data": self.data,
            "evidence": [item.to_dict() for item in self.evidence],
            "undo": self.undo,
            "cost_usd": round(self.cost_usd, 6),
            "duration_ms": self.duration_ms,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ToolResult":
        return cls(
            status=raw["status"],
            data=raw.get("data") or {},
            evidence=[Evidence(**item) for item in raw.get("evidence") or []],
            undo=raw.get("undo"),
            cost_usd=raw.get("cost_usd", 0.0),
            duration_ms=raw.get("duration_ms", 0),
        )
