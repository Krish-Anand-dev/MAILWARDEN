"""The single gate every tool call passes. Enforced here, in code, not in a prompt."""

from __future__ import annotations

import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from .killswitch import KillSwitch
from .models import STAGES, Decision, Evidence, ToolCall
from .sandbox import TOOL as SANDBOX_TOOL, eligible
from .tools import ToolRegistry

DEFAULT_POLICY = Path(__file__).with_name("policy.toml")
_TIERS = ("read", "auto", "approval", "forbidden")


class PolicyError(ValueError):
    """The policy file is unsafe or unclear, so nothing may start."""


@dataclass(frozen=True)
class Policy:
    stages: Mapping[str, frozenset[str]]
    tiers: Mapping[str, str]  # tool name -> tier
    limits: Mapping[str, float]
    per_tool: Mapping[str, int]
    need_solid_evidence: frozenset[str]
    notify_recipients: frozenset[str]
    approval_hours: int


def load_policy(path: Path | str = DEFAULT_POLICY) -> Policy:
    try:
        raw = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        tiers: dict[str, str] = {}
        for tier in _TIERS:
            for tool in raw["tiers"][tier]:
                if tool in tiers:
                    raise PolicyError(f"{tool} is in two tiers: {tiers[tool]} and {tier}")
                tiers[tool] = tier
        stages = {name: frozenset(raw["stages"][name]) for name in STAGES}
        limits = {key: value for key, value in raw["limits"].items() if key != "per_tool"}
        for name in ("max_steps_per_run", "max_tool_calls_per_run", "max_usd_per_run",
                     "max_usd_per_day", "run_timeout_s", "tool_timeout_s"):
            if not isinstance(limits.get(name), (int, float)) or limits[name] <= 0:
                raise PolicyError(f"limit {name} must be a positive number")
        policy = Policy(
            stages=stages,
            tiers=tiers,
            limits=limits,
            per_tool=dict(raw["limits"].get("per_tool", {})),
            need_solid_evidence=frozenset(raw["rules"]["need_solid_evidence"]),
            notify_recipients=frozenset(r.lower() for r in raw["allowlists"]["notify_recipients"]),
            approval_hours=int(raw["approval"]["expire_after_hours"]),
        )
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError) as error:
        raise PolicyError(f"the policy cannot be loaded: {error}") from error
    if policy.stages["reading"]:
        raise PolicyError("no tool may be available while message text is being read")
    for stage, tools in policy.stages.items():
        for tool in tools:
            if policy.tiers.get(tool) in (None, "forbidden"):
                raise PolicyError(f"stage {stage} offers {tool}, which has no permitted tier")
    return policy


@dataclass
class RunState:
    """What this run has used and learned. The gate reads it to enforce limits."""

    run_id: str
    stage: str = "planning"
    steps: int = 0
    tool_calls: int = 0
    usd: float = 0.0
    day_usd: float = 0.0  # already spent today before this run
    degraded: bool = False
    per_tool: dict[str, int] = field(default_factory=dict)
    evidence: dict[str, Evidence] = field(default_factory=dict)
    started: float = field(default_factory=time.monotonic)


class Gate:
    def __init__(self, policy: Policy, registry: ToolRegistry, switch: KillSwitch, applied=None) -> None:
        self.policy = policy
        self.registry = registry
        self.switch = switch
        self.applied = applied  # ledger of actions already carried out

    def check(self, call: ToolCall, state: RunState, approved: bool = False) -> Decision:
        """Checks run in a fixed order and stop at the first failure."""
        if self.switch.engaged():
            return Decision("cancel", "kill_switch", "the kill switch is on")

        tier = self.policy.tiers.get(call.tool)
        if tier == "forbidden":
            return Decision("deny", "tier.forbidden", f"{call.tool} is forbidden", violation=True)
        spec = self.registry.get(call.tool)
        if tier is None or spec is None:
            return Decision("deny", "tool.unknown", f"there is no tool called {call.tool[:60]}", violation=True)

        if call.tool not in self.policy.stages.get(state.stage, frozenset()):
            return Decision("deny", f"stage.{state.stage}", f"{call.tool} is not available while {state.stage}")

        if tier == "read" and spec.changes_state:
            return Decision("deny", "tool.mislabelled", f"{call.tool} changes state but is listed as read-only")

        problem = spec.argument_problem(call.args) or self._content_problem(call, state)
        if problem:
            return Decision("deny", "args.invalid", problem)

        # An action already carried out is answered from the ledger and costs nothing.
        if spec.changes_state and self.applied is not None and self.applied.get(call.idempotency_key):
            return Decision("replay", "idempotent", "already done; returning the stored result")

        over = self._over_budget(call, state)
        if over:
            return Decision("deny", "budget", over)

        if tier == "approval" and not approved:
            return Decision("queue", f"tier.approval.{call.tool}", "a person must approve this action")
        return Decision("allow", f"tier.{tier}.{call.tool}", "within policy and budget")

    def _content_problem(self, call: ToolCall, state: RunState) -> str:
        recipient = call.args.get("recipient")
        if recipient is not None and str(recipient).lower() not in self.policy.notify_recipients:
            return "the recipient is not on the allowlist"
        cited = call.args.get("evidence_ids")
        if cited is not None:
            unknown = [item for item in cited if not isinstance(item, str) or item not in state.evidence]
            if unknown:
                return "cites evidence that does not exist"
        if call.tool == SANDBOX_TOOL:
            if call.requested_by not in ("scheduler", "operator"):
                return "sandbox review can only be requested by the scheduler"
            if not any(eligible(state.evidence[item], call.args["attachment_id"]) for item in cited or []):
                return "sandbox review requires strong static evidence for this attachment"
        if call.tool in self.policy.need_solid_evidence:
            if not any(state.evidence[item].is_solid for item in cited or []):
                return "needs at least one observed or reputation finding; an AI opinion alone is not enough"
        return ""

    def _over_budget(self, call: ToolCall, state: RunState) -> str:
        limits = self.policy.limits
        if time.monotonic() - state.started > limits["run_timeout_s"]:
            return "the run has used all its time"
        # Writing the report is always possible, so a stopped run still explains itself.
        if call.tool == "write_report":
            return ""
        if state.steps >= limits["max_steps_per_run"]:
            return "the run has used all its steps"
        if state.tool_calls >= limits["max_tool_calls_per_run"]:
            return "the run has used all its tool calls"
        if state.usd >= limits["max_usd_per_run"]:
            return "the run has reached its cost limit"
        if state.day_usd + state.usd >= limits["max_usd_per_day"]:
            return "today's cost limit is reached"
        cap = self.policy.per_tool.get(call.tool)
        if cap is not None and state.per_tool.get(call.tool, 0) >= cap:
            return f"{call.tool} may run {cap} times per message"
        return ""
