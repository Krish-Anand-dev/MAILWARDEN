"""The only path from "the agent wants to" to "it happened"."""

from __future__ import annotations

import asyncio
import inspect
import time

from .models import Decision, Evidence, ToolCall, ToolResult
from .policy import Gate, RunState
from .store import Store
from .tools import ToolSpec
from .trace import TraceWriter

POLL_S = 0.05  # how often a running tool is checked against the kill switch


class Dispatcher:
    def __init__(self, gate: Gate, store: Store, trace: TraceWriter) -> None:
        self.gate = gate
        self.gate.applied = store
        self.store = store
        self.trace = trace
        self._halt_logged = False

    async def call(self, tool: str, args: dict, state: RunState, requested_by: str = "planner") -> ToolResult:
        call = ToolCall(state.run_id, state.steps + 1, tool, args, requested_by)
        decision = self.gate.check(call, state)
        state.steps += 1
        self._log_decision(call, decision)

        if decision.outcome == "cancel":
            return self._halted(call, state)
        if decision.outcome == "deny":
            state.degraded = state.degraded or decision.rule_id == "budget"
            return ToolResult("denied", {"reason": decision.reason, "rule_id": decision.rule_id})
        if decision.outcome == "replay":
            result = ToolResult.from_dict(self.store.get(call.idempotency_key))
            self.trace.write("tool_result", {"tool": tool, "status": result.status, "reason": "stored result"})
            return result
        if decision.outcome == "queue":
            return self._queue(call, state)
        return await self._run(call, state)

    async def execute_approved(self, approval_id: int, state: RunState) -> ToolResult:
        """Run an action a person approved. The gate checks it again, as the world may have changed."""
        entry = self.store.approval(approval_id)
        if entry is None or entry["status"] != "approved":
            return ToolResult("denied", {"reason": "this request is not approved", "rule_id": "approval.state"})
        state.stage = "acting"
        for item in entry["evidence"]:
            state.evidence.setdefault(item["id"], Evidence(**item))
        call = ToolCall(state.run_id, state.steps + 1, entry["tool"], entry["args"], "operator")
        decision = self.gate.check(call, state, approved=True)
        state.steps += 1
        self._log_decision(call, decision)

        if decision.outcome == "cancel":
            return self._halted(call, state)  # stays approved; a person can run it after resuming
        if decision.outcome == "replay":
            self.store.move(approval_id, "approved", "executed", "had already been done")
            return ToolResult.from_dict(self.store.get(call.idempotency_key))
        if decision.outcome != "allow":
            self.store.move(approval_id, "approved", "blocked", decision.reason)
            self.trace.write("approval_resolved", {"approval_id": approval_id, "status": "blocked", "reason": decision.reason})
            return ToolResult("denied", {"reason": decision.reason, "rule_id": decision.rule_id})
        result = await self._run(call, state)
        if result.status == "ok":
            self.store.move(approval_id, "approved", "executed")
            self.trace.write("approval_resolved", {"approval_id": approval_id, "status": "executed"})
        return result

    def _log_decision(self, call: ToolCall, decision: Decision) -> None:
        self.trace.write("policy_decision", {
            "tool": call.tool[:80], "step": call.step, "requested_by": call.requested_by,
            **decision.to_dict(),
        })

    def _queue(self, call: ToolCall, state: RunState) -> ToolResult:
        cited = [state.evidence[item].to_dict() for item in call.args.get("evidence_ids", [])]
        approval_id = self.store.request(state.run_id, call.tool, call.args, cited,
                                         call.idempotency_key, self.gate.policy.approval_hours)
        self.trace.write("approval_requested", {"approval_id": approval_id, "tool": call.tool, "args": call.args})
        return ToolResult("queued", {"approval_id": approval_id})

    def _halted(self, call: ToolCall, state: RunState) -> ToolResult:
        state.degraded = True
        if not self._halt_logged:
            self.trace.write("kill_switch", {"last_step": call.step, "tool": call.tool,
                                             **self.gate.switch.details()})
            self._halt_logged = True
        return ToolResult("cancelled", {"reason": "the kill switch is on"})  # logged by the caller

    async def _run(self, call: ToolCall, state: RunState) -> ToolResult:
        spec = self.gate.registry.get(call.tool)
        state.tool_calls += 1
        state.per_tool[call.tool] = state.per_tool.get(call.tool, 0) + 1
        self.trace.write("tool_call", call.to_dict())
        started = time.monotonic()
        result = await self._guarded(spec, call, state)
        result.duration_ms = int((time.monotonic() - started) * 1000)
        state.usd += result.cost_usd
        for item in result.evidence:
            state.evidence[item.id] = item
        if result.status in ("error", "degraded"):
            state.degraded = True
        elif result.status == "ok" and spec.changes_state:
            self.store.record(call.idempotency_key, result.to_dict())
            if result.undo:
                self.store.save_undo(result.undo["token"], call.idempotency_key, call.tool,
                                     call.args, result.undo["how"])
        self.trace.write("tool_result", {"tool": call.tool, **result.to_dict()})
        if self.gate.switch.engaged() and result.status != "cancelled":
            self._halted(call, state)
        return result

    async def _guarded(self, spec: ToolSpec, call: ToolCall, state: RunState) -> ToolResult:
        """Run one tool, cancelling it the moment the switch is thrown or its time is up."""
        if inspect.iscoroutinefunction(spec.handler):
            task = asyncio.ensure_future(spec.handler(dict(call.args)))
        else:
            task = asyncio.ensure_future(asyncio.to_thread(spec.handler, dict(call.args)))
        deadline = time.monotonic() + self.gate.policy.limits["tool_timeout_s"]
        while True:
            done, _ = await asyncio.wait({task}, timeout=POLL_S)
            if done:
                break  # it has happened, so it is recorded even if the switch is now on
            if self.gate.switch.engaged():
                if await self._abandon(task):
                    return self._halted(call, state)
                break
            if time.monotonic() > deadline:
                if await self._abandon(task):
                    return ToolResult("error", {"reason": "the tool took too long"})
                break
        try:
            result = task.result()
        except Exception as error:  # a failing tool degrades the run, it does not end it
            return ToolResult("error", {"reason": f"{type(error).__name__}: {str(error)[:200]}"})
        if not isinstance(result, ToolResult):
            return ToolResult("error", {"reason": "the tool returned something unexpected"})
        return result

    @staticmethod
    async def _abandon(task: asyncio.Future) -> bool:
        """Cancel a tool. False means it completed anyway and its result must be kept."""
        task.cancel()
        await asyncio.wait({task}, timeout=1)
        return not task.done() or task.cancelled() or task.exception() is not None
