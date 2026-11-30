"""One message, start to finish, with nobody at the keyboard.

parse -> read (no tools) -> plan and check -> judge -> verify -> act -> report
"""

from __future__ import annotations

import asyncio
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from ..actions import action_tools
from ..checks import check_tools
from ..checks.images import images_in
from ..dispatcher import POLL_S, Dispatcher
from ..killswitch import KillSwitch
from ..mail.mailbox import SETTLE_S, Mailbox, MailboxError
from ..mail.parse import parse_forwarded, parse_message
from ..memory import Memory
from ..policy import Gate, Policy, RunState, load_policy
from ..scheduling import Calendar
from ..sandbox import TOOL as SANDBOX_TOOL, sandbox_request, sandbox_tool
from ..store import Store
from ..text import domain_of, safe_token
from ..tools import ToolRegistry
from ..trace import TraceWriter
from .assist import assist_tools, conflict_evidence, next_step
from .models import ModelError, OfflineModel
from .reader import Reading, prepare_text, reading_evidence, validate
from .recall import memory_tools, message_indicators, proven_bad
from .report import attack_tool, build, claims_from, report_tool, verify_claims
from .verdict import judge, plan_actions

# These always run when they apply, whatever the planner chooses.
REQUIRED = ("check_auth", "inspect_sender", "inspect_content", "correlate_campaign")
MAX_PLANNER_ROUNDS = 6


def plain(value: object, limit: int = 120) -> str:
    """A model's short reason, cut to ordinary characters for the trace and monitor."""
    return " ".join(re.sub(r"[^A-Za-z0-9 .,:;'()/-]", " ", str(value)).split())[:limit]


class Halted(Exception):
    """The kill switch was thrown."""


@dataclass
class Outcome:
    message_id: str
    run_id: str
    status: str  # done | degraded | halted | failed | skipped
    verdict: str = ""
    score: int = 0
    trace: Path | None = None


class Agent:
    def __init__(self, mailbox: Mailbox, state_dir: Path | str, model=None,
                 policy: Policy | None = None, listener=None) -> None:
        self.mailbox = mailbox
        self.state_dir = Path(state_dir)
        self.model = model or OfflineModel()
        self.policy = policy or load_policy()
        self.store = Store(self.state_dir)
        self.switch = KillSwitch(self.state_dir)
        self.memory = Memory(self.state_dir)
        self.listener = listener
        self.pace_s = 0.0  # a pause between steps, so a person can follow a demonstration

    async def _ask_model(self, function, argument, state: RunState):
        """Call the model, giving up at once if the switch is thrown."""
        if self.switch.engaged():
            raise Halted
        spent = state.day_usd + state.usd
        if state.usd >= self.policy.limits["max_usd_per_run"] or spent >= self.policy.limits["max_usd_per_day"]:
            raise ModelError("the spending limit is reached")
        task = asyncio.ensure_future(asyncio.to_thread(function, argument))
        deadline = asyncio.get_running_loop().time() + self.policy.limits["tool_timeout_s"]
        while not task.done():
            await asyncio.wait({task}, timeout=POLL_S)
            if self.switch.engaged():
                task.cancel()
                raise Halted
            if asyncio.get_running_loop().time() > deadline:
                task.cancel()
                raise ModelError("the model took too long")
        try:
            answer, cost = task.result()
        except ModelError:
            raise
        except Exception as error:
            raise ModelError(f"the model failed: {type(error).__name__}") from None
        state.usd += cost
        return answer

    async def process(self, message_id: str, reason: str = "new_mail") -> Outcome:
        run_id = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-{uuid.uuid4().hex[:6]}"
        if self.switch.engaged():
            return Outcome(message_id, run_id, "halted")
        try:
            if not self.store.begin_message(message_id, run_id):
                return Outcome(message_id, run_id, "skipped")
        except sqlite3.Error:
            # Storage is locked or full. Nothing is acted on without a record, and the message
            # stays untouched so a later pass takes it up again.
            return Outcome(message_id, run_id, "failed")
        trace = TraceWriter(self.state_dir / "traces" / f"{run_id}.jsonl", run_id, self.listener)
        trace.write("run_started", {"message_id": message_id, "model": self.model.name, "reason": reason})
        state = RunState(run_id, stage="reading", day_usd=self.store.spent_today())
        try:
            outcome = await self._investigate(message_id, state, trace, reason)
        except Halted:
            if not trace.stop_recorded:  # the dispatcher records it when a tool was involved
                trace.write("kill_switch", {"stage": state.stage, **self.switch.details()})
            outcome = Outcome(message_id, run_id, "halted")
        except Exception as error:  # one bad message must not stop the agent
            trace.write("tool_result", {"tool": "agent", "status": "error",
                                        "reason": f"{type(error).__name__}: {str(error)[:200]}"})
            outcome = Outcome(message_id, run_id, "failed")
        trace.write("run_finished", {"status": outcome.status, "verdict": outcome.verdict,
                                     "cost_usd": round(state.usd, 6)})
        try:
            self.store.add_spend(state.usd)
            # A halted run stays open, so it is taken up again after an operator resumes.
            if outcome.status != "halted":
                self.store.finish_message(message_id, outcome.status)
        except sqlite3.Error:
            # Left open on purpose: the next pass reruns it as a new run, and finished actions are not repeated.
            if outcome.status == "done":
                outcome.status = "degraded"
        outcome.trace = trace.path
        return outcome

    async def _investigate(self, message_id: str, state: RunState, trace: TraceWriter, reason: str) -> Outcome:
        parse = parse_forwarded if self.mailbox.is_forwarded(message_id) else parse_message
        message = parse(self.mailbox.read(message_id))
        message.id = message_id
        shown = "forwarded text" if message.source == "forwarded" else safe_token(domain_of(message.from_address), 80)
        trace.write("parsed", {"sender": shown, "source": message.source, "links": len(message.urls), "attachments": len(message.attachments),
                               "size": message.size, "problems": message.problems})

        pending: dict[str, tuple[str, dict]] = {}
        learned: dict = {}
        registry = ToolRegistry([
            *check_tools({message_id: message}),
            *action_tools(self.mailbox, self.store, self.state_dir / "outputs"),
            sandbox_tool(self.mailbox),
            *memory_tools(self.memory, message, learned),
            *assist_tools(message, self.state_dir / "outputs", Calendar(self.state_dir / "calendar")),
            attack_tool(state.evidence),
            report_tool(self.state_dir / "reports", pending),
        ])
        agent = Dispatcher(Gate(self.policy, registry, self.switch), self.store, trace)

        # 1. Read, with no tools available.
        reading = Reading()
        try:
            reading = validate(await self._ask_model(self.model.read, prepare_text(message), state))
            trace.write("reader_output", reading.to_dict())
        except (ModelError, ValueError) as error:
            state.degraded = True
            trace.write("reader_output", {"status": "discarded", "reason": str(error)[:200]})
        for item in reading_evidence(reading):
            state.evidence[item.id] = item

        # 2. Plan and check.
        state.stage = "planning"
        ran = await self._plan(message_id, message, reading, state, agent, trace)

        for item in conflict_evidence(message):
            state.evidence[item.id] = item

        # 3. Judge, then verify every claim against the evidence.
        verdict = judge(state.evidence, state.degraded)
        claims, dropped = verify_claims(claims_from(verdict, state.evidence), state.evidence)
        trace.write("verifier_result", {"status": "ok", "verdict": verdict.label, "score": verdict.score,
                                        "claims": len(claims), "dropped": len(dropped)})
        techniques = []
        if verdict.reasons:
            mapped = await self._call(agent, "map_attack", {"evidence_ids": verdict.reasons}, state)
            techniques = mapped.data.get("techniques", [])

        # 4. Act.
        state.stage = "acting"
        sender = safe_token(domain_of(message.from_address), 253)
        actions = []
        steps = plan_actions(verdict, state.evidence, message_id, sender)
        helpful = next_step(message, verdict)
        if helpful and reason == "new_mail":
            steps.append(helpful)
        if reason == "new_mail" and (review := sandbox_request(message, state.evidence)):
            steps.append((SANDBOX_TOOL, review))
        for tool, args in steps:
            result = await self._call(agent, tool, args, state)
            entry = {"tool": tool, "status": result.status, "undo": (result.undo or {}).get("token"),
                     "approval_id": result.data.get("approval_id")}
            for key in ("result", "when", "draft"):
                if result.data.get(key):
                    entry[key] = result.data[key]
            actions.append(entry)
            trace.write("action", entry)
            if result.status in ("denied", "error"):
                state.degraded = True

        solid = [i for i in verdict.reasons if state.evidence[i].is_solid]
        learned.update(verdict=verdict.label, indicators=message_indicators(message),
                       bad=proven_bad(message, state.evidence) if verdict.label == "dangerous" else [])
        recorded = await self._call(agent, "update_memory",
                                    {"message_id": message_id, "run_id": state.run_id, "evidence_ids": solid}, state)
        if recorded.status != "ok":
            state.degraded = True

        status = "degraded" if state.degraded else "done"
        run = {"run_id": state.run_id, "message_id": message_id, "sender_domain": sender,
               "model": self.model.name, "cost_usd": round(state.usd, 6), "checks": ran, "actions": actions,
               "techniques": techniques, "status": status, "trace": f"traces/{state.run_id}.jsonl",
               "reading": reading.to_dict()}
        pending[state.run_id] = build(run, verdict, state.evidence, claims)
        await self._call(agent, "write_report", {"run_id": state.run_id}, state)
        return Outcome(message_id, state.run_id, status, verdict.label, verdict.score)

    async def _call(self, agent: Dispatcher, tool: str, args: dict, state: RunState,
                    requested_by: str = "scheduler"):
        if self.pace_s:
            await asyncio.sleep(self.pace_s)
        result = await agent.call(tool, args, state, requested_by)
        if result.status == "cancelled":
            raise Halted
        return result

    async def _plan(self, message_id, message, reading, state, agent, trace) -> list[str]:
        """Let the planner choose checks one at a time, then fill any required gap."""
        checks = [name for name in agent.gate.registry.names()
                  if self.policy.tiers.get(name) == "read" and name != "map_attack"]
        ran: list[str] = []
        model = self.model
        for _ in range(MAX_PLANNER_ROUNDS):
            view = {
                "message": {"source": message.source, "links": len(message.urls),
                            "attachments": len(message.attachments), "images": len(images_in(message)),
                            "has_hidden_text": bool(message.hidden_text.strip())},
                "reading": reading.planner_view(),
                "findings": [{"id": e.id, "title": e.title, "status": e.status, "direction": e.direction}
                             for e in state.evidence.values() if e.kind != "ai_inferred"],
                "available_tools": [c for c in checks if c not in ran],
                "done": list(ran),
            }
            if not view["available_tools"]:
                break
            try:
                choice = await self._ask_model(model.plan, view, state)
                if not isinstance(choice, dict):
                    raise ModelError("the planner did not return an object")
            except ModelError as error:
                # Offline rules take over the choosing, so no check is lost.
                trace.write("planner_decision", {"status": "fallback", "reason": str(error)[:200]})
                if type(model) is OfflineModel:  # nothing left to fall back to
                    break
                model = OfflineModel()
                continue
            wanted = choice.get("tools") if isinstance(choice.get("tools"), list) else [choice.get("tool")]
            wanted = [str(t)[:60] for t in wanted[:3] if t]
            trace.write("planner_decision", {"tool": ", ".join(wanted), "done": bool(choice.get("done")),
                                             "reason": plain(choice.get("why", ""))})
            if choice.get("done") or not [t for t in wanted if t not in ran]:
                break
            for tool in wanted:
                if tool in ran:
                    continue
                # Arguments are filled in by code; the planner only names the check.
                result = await self._call(agent, tool, {"message_id": message_id}, state, "planner")
                ran.append(tool)
                if result.status == "denied" and result.data.get("rule_id") == "budget":
                    break
        needed = [*(["decode_qr"] if images_in(message) else []), *REQUIRED,
                  *(["inspect_urls"] if message.urls else []),
                  *(["analyze_attachment"] if message.attachments else [])]
        for tool in needed:
            if tool not in ran:
                trace.write("planner_decision", {"tool": tool, "reason": "required_check"})
                result = await self._call(agent, tool, {"message_id": message_id}, state)
                ran.append(tool)
                if result.status != "ok":
                    state.degraded = True
        return [tool for tool in ran if tool in checks]

    async def retro_hunt(self) -> list[Outcome]:
        """Check past mail again when something it carried has since turned out to be bad."""
        outcomes, done = [], set()
        for message_id, kind, value in self.memory.to_recheck():
            if self.switch.engaged():
                break
            if message_id not in done:
                if not self.mailbox.find(message_id, ("inbox",)):
                    self.memory.mark_rechecked(message_id, kind, value)
                    continue
                self.store.reopen_message(message_id)
                outcome = await self.process(message_id, "retro_hunt")
                if outcome.status == "halted":
                    break
                outcomes.append(outcome)
                done.add(message_id)
            self.memory.mark_rechecked(message_id, kind, value)
        return outcomes

    async def drain(self, settle_s: float = 0.0) -> list[Outcome]:
        """Handle everything waiting in the inbox, then look back at older mail."""
        if not self.switch.engaged():
            self.memory.load_feeds(self.state_dir / "intel")
        outcomes = []
        waiting = self.mailbox.list("inbox", settle_s)
        try:
            # A run cut off after it quarantined its message would otherwise never be taken up again.
            waiting += [m for m in self.mailbox.list("quarantine")
                        if m not in waiting and self.store.message_status(m) == "processing"]
        except sqlite3.Error:
            pass
        for message_id in waiting:
            if self.switch.engaged():
                break
            try:
                if self.store.message_status(message_id) not in (None, "processing"):
                    continue
            except sqlite3.Error:
                continue
            outcomes.append(await self.process(message_id))
        return outcomes + await self.retro_hunt()

    async def watch(self, interval_s: float = 2.0, notify=print) -> None:
        """Run until the process ends. While the switch is on, nothing is touched."""
        paused = False
        while True:
            if self.switch.engaged():
                if not paused:
                    notify("Stopped by the kill switch. Waiting for: mailwarden resume")
                paused = True
            else:
                paused = False
                try:
                    for outcome in await self.drain(SETTLE_S):
                        notify(f"{outcome.message_id}: {outcome.verdict or outcome.status} ({outcome.score})")
                except MailboxError as error:
                    notify(f"Mailbox problem: {error}. Trying again.")
            await asyncio.sleep(interval_s)
