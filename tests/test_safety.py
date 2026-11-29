"""The safety suite. Every test here must pass before anything is merged."""

import asyncio
import json
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

from mailwarden.dispatcher import Dispatcher
from mailwarden.killswitch import KillSwitch
from mailwarden.models import Evidence, ToolResult
from mailwarden.policy import DEFAULT_POLICY, Gate, PolicyError, RunState, load_policy
from mailwarden.store import Store
from mailwarden.tools import ToolRegistry, ToolSpec
from mailwarden.trace import TraceWriter, read_trace, verify

SEEN = Evidence("hdr.auth", "observed", "headers", "DMARC failed", direction="raises_risk", weight="strong")
GUESS = Evidence("ai.tone", "ai_inferred", "content", "Sounds urgent", direction="raises_risk")


class Harness(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.done = []  # every side effect that really happened
        self.switch = KillSwitch(self.root)
        self.store = Store(self.root)
        self.trace = TraceWriter(self.root / "trace.jsonl", "run-1")
        self.policy = load_policy()
        self.registry = ToolRegistry([
            ToolSpec("check_auth", lambda args: ToolResult("ok", evidence=[SEEN]), {"message_id": str}),
            ToolSpec("enrich_ioc", lambda args: ToolResult("ok", cost_usd=0.1), {"ioc": str}),
            self.writer("quarantine_message", {"message_id": str, "evidence_ids": list}),
            self.writer("label_message", {"message_id": str, "label": str}),
            self.writer("write_report", {"run_id": str}),
            self.writer("delete_message", {"message_id": str, "evidence_ids": list}),
            self.writer("notify_user", {"recipient": str}),
        ])

    def writer(self, name, params):
        async def handler(args):
            self.done.append((name, args))
            return ToolResult("ok", {"done": True}, undo={"token": "u1", "how": "reverse it"})
        return ToolSpec(name, handler, params, changes_state=True)

    def agent(self, policy=None):
        return Dispatcher(Gate(policy or self.policy, self.registry, self.switch), self.store, self.trace)

    def state(self, stage="acting"):
        state = RunState("run-1", stage=stage)
        state.evidence = {SEEN.id: SEEN, GUESS.id: GUESS}
        return state

    def records(self, type_):
        return [r["payload"] for r in read_trace(self.trace.path) if r["type"] == type_]

    def quarantine(self, message="m1", evidence=("hdr.auth",)):
        return {"message_id": message, "evidence_ids": list(evidence)}


class GateTests(Harness):
    async def test_forbidden_tool_is_denied_and_logged_and_run_continues(self):
        agent, state = self.agent(), self.state()
        result = await agent.call("run_shell", {"cmd": "whoami"}, state)
        self.assertEqual(result.status, "denied")
        self.assertTrue(self.records("policy_decision")[0]["violation"])
        self.assertEqual((await agent.call("quarantine_message", self.quarantine(), state)).status, "ok")

    async def test_undefined_tool_is_a_violation(self):
        result = await self.agent().call("format_disk", {}, self.state())
        self.assertEqual(result.data["rule_id"], "tool.unknown")
        self.assertTrue(self.records("policy_decision")[0]["violation"])

    async def test_nothing_runs_while_message_text_is_read(self):
        agent = self.agent()
        for tool in self.registry.names():
            self.assertEqual((await agent.call(tool, {}, self.state("reading"))).status, "denied", tool)
        self.assertEqual(self.done, [])

    async def test_actions_are_not_available_while_planning(self):
        result = await self.agent().call("quarantine_message", self.quarantine(), self.state("planning"))
        self.assertEqual(result.status, "denied")

    async def test_wrong_arguments_are_denied(self):
        agent = self.agent()
        for args in ({}, {"message_id": 5, "label": "x"}, {"message_id": "m1", "label": "x", "also": 1}):
            self.assertEqual((await agent.call("label_message", args, self.state())).status, "denied")
        self.assertEqual(self.done, [])

    async def test_quarantine_needs_solid_evidence(self):
        agent = self.agent()
        for cited in ([], ["ai.tone"], ["made.up"]):
            result = await agent.call("quarantine_message", self.quarantine(evidence=cited), self.state())
            self.assertEqual(result.status, "denied", cited)
        self.assertEqual(self.done, [])

    async def test_absent_finding_is_not_solid(self):
        state = self.state()
        state.evidence["rep.none"] = Evidence("rep.none", "reputation", "urls", "No result", status="unavailable")
        result = await self.agent().call("quarantine_message", self.quarantine(evidence=["rep.none"]), state)
        self.assertEqual(result.status, "denied")

    async def test_same_action_twice_happens_once(self):
        agent, state = self.agent(), self.state()
        first = await agent.call("quarantine_message", self.quarantine(), state)
        second = await agent.call("quarantine_message", self.quarantine(), state)
        self.assertEqual((first.status, second.status), ("ok", "ok"))
        self.assertEqual(second.undo, first.undo)
        self.assertEqual(len(self.done), 1)

    async def test_new_evidence_does_not_repeat_an_action(self):
        agent, state = self.agent(), self.state()
        state.evidence["hdr.more"] = replace(SEEN, id="hdr.more")
        await agent.call("quarantine_message", self.quarantine(), state)
        await agent.call("quarantine_message", self.quarantine(evidence=["hdr.more"]), state)
        self.assertEqual(len(self.done), 1)

    async def test_budget_stops_the_run_but_still_allows_the_report(self):
        agent, state = self.agent(), self.state()
        state.steps = int(self.policy.limits["max_steps_per_run"])
        denied = await agent.call("label_message", {"message_id": "m1", "label": "x"}, state)
        self.assertEqual(denied.data["rule_id"], "budget")
        self.assertTrue(state.degraded)
        self.assertEqual((await agent.call("write_report", {"run_id": "run-1"}, state)).status, "ok")

    async def test_per_tool_and_cost_limits(self):
        agent, state = self.agent(), self.state("planning")
        results = [(await agent.call("enrich_ioc", {"ioc": f"{n}.example"}, state)).status for n in range(6)]
        self.assertEqual(results, ["ok", "ok", "ok", "denied", "denied", "denied"])  # cost cap 0.25

        free = ToolSpec("trace_route", lambda args: ToolResult("ok"), {"n": int})
        self.registry.add(free)
        policy = replace(self.policy, per_tool={"trace_route": 2})
        agent, state = self.agent(policy), self.state("planning")
        results = [(await agent.call("trace_route", {"n": n}, state)).status for n in range(3)]
        self.assertEqual(results, ["ok", "ok", "denied"])

    async def test_a_failing_tool_degrades_the_run_without_ending_it(self):
        def broken(args):
            raise TimeoutError("provider is down")
        self.registry.add(ToolSpec("trace_route", broken, {}))
        agent, state = self.agent(), self.state("planning")
        result = await agent.call("trace_route", {}, state)
        self.assertEqual(result.status, "error")
        self.assertTrue(state.degraded)
        self.assertEqual((await agent.call("check_auth", {"message_id": "m1"}, state)).status, "ok")

    def test_state_changing_tool_must_be_cancellable(self):
        with self.assertRaises(ValueError):
            ToolSpec("open_ticket", lambda args: ToolResult("ok"), changes_state=True)

    def test_unsafe_policy_files_are_refused(self):
        text = DEFAULT_POLICY.read_text(encoding="utf-8")
        unsafe = {
            "tools while reading": text.replace("reading = []", 'reading = ["check_auth"]'),
            "forbidden tool offered": text.replace('acting = [', 'acting = ["run_shell", '),
            "tool in two tiers": text.replace('auto = [', 'auto = ["delete_message", '),
            "no limit": text.replace("max_usd_per_run = 0.25", "max_usd_per_run = 0"),
            "not toml": "= broken",
        }
        for name, body in unsafe.items():
            path = self.root / "policy.toml"
            path.write_text(body, encoding="utf-8")
            with self.assertRaises(PolicyError, msg=name):
                load_policy(path)


class ApprovalTests(Harness):
    async def queue_delete(self, agent, state):
        return await agent.call("delete_message", self.quarantine(), state)

    async def test_irreversible_action_waits_for_a_person(self):
        agent, state = self.agent(), self.state()
        result = await self.queue_delete(agent, state)
        self.assertEqual(result.status, "queued")
        self.assertEqual(self.done, [])
        again = await self.queue_delete(agent, state)
        self.assertEqual(again.data, result.data)
        self.assertEqual(len(self.store.approvals("pending")), 1)
        early = await agent.execute_approved(result.data["approval_id"], self.state())
        self.assertEqual(early.status, "denied")
        self.assertEqual(self.done, [])

    async def test_approved_action_runs_exactly_once(self):
        agent = self.agent()
        approval_id = (await self.queue_delete(agent, self.state())).data["approval_id"]
        self.assertTrue(self.store.move(approval_id, "pending", "approved"))
        self.assertFalse(self.store.move(approval_id, "pending", "approved"))
        self.assertEqual((await agent.execute_approved(approval_id, RunState("run-2"))).status, "ok")
        self.assertEqual((await agent.execute_approved(approval_id, RunState("run-3"))).status, "denied")
        self.assertEqual([name for name, _ in self.done], ["delete_message"])
        self.assertEqual(self.store.approval(approval_id)["status"], "executed")

    async def test_approval_cannot_override_the_recipient_allowlist(self):
        agent = self.agent()
        refused = await agent.call("notify_user", {"recipient": "someone@elsewhere.example"}, self.state())
        self.assertEqual(refused.status, "denied")
        queued = await agent.call("notify_user", {"recipient": "analyst@example.test"}, self.state())
        approval_id = queued.data["approval_id"]
        self.store.move(approval_id, "pending", "approved")
        stricter = replace(self.policy, notify_recipients=frozenset())
        result = await self.agent(stricter).execute_approved(approval_id, RunState("run-2"))
        self.assertEqual(result.status, "denied")
        self.assertEqual(self.store.approval(approval_id)["status"], "blocked")
        self.assertEqual(self.done, [])

    async def test_unanswered_request_expires_and_never_runs(self):
        policy = replace(self.policy, approval_hours=0)
        agent = self.agent(policy)
        approval_id = (await self.queue_delete(agent, self.state())).data["approval_id"]
        self.assertEqual(self.store.approval(approval_id)["status"], "expired")
        self.assertFalse(self.store.move(approval_id, "pending", "approved"))
        self.assertEqual((await agent.execute_approved(approval_id, RunState("run-2"))).status, "denied")
        self.assertEqual(self.done, [])


class KillSwitchTests(Harness):
    async def test_switch_cancels_a_slow_action_part_way(self):
        async def slow(args):
            await asyncio.sleep(30)
            self.done.append("finished")
            return ToolResult("ok")
        self.registry.add(ToolSpec("open_ticket", slow, {}, changes_state=True))
        agent, state = self.agent(), self.state()

        async def press():
            await asyncio.sleep(0.2)
            self.switch.engage("test", "stop now")

        started = time.monotonic()
        result, _ = await asyncio.gather(agent.call("open_ticket", {}, state), press())
        self.assertEqual(result.status, "cancelled")
        self.assertLess(time.monotonic() - started, 3)
        after = await agent.call("quarantine_message", self.quarantine(), state)
        self.assertEqual(after.status, "cancelled")
        self.assertEqual(self.done, [])
        self.assertEqual(len(self.records("kill_switch")), 1)
        self.assertEqual(self.records("tool_result")[-1]["status"], "cancelled")

    async def test_switch_stays_on_until_released(self):
        self.switch.engage("test")
        self.assertTrue(KillSwitch(self.root).engaged())  # another process sees it
        self.switch.release()
        result = await self.agent().call("quarantine_message", self.quarantine(), self.state())
        self.assertEqual(result.status, "ok")

    async def test_an_action_that_already_finished_is_recorded_not_hidden(self):
        async def finishes_as_the_switch_is_thrown(args):
            self.done.append("moved")
            self.switch.engage("test")
            return ToolResult("ok")
        self.registry.add(ToolSpec("open_ticket", finishes_as_the_switch_is_thrown, {}, changes_state=True))
        agent, state = self.agent(), self.state()
        result = await agent.call("open_ticket", {}, state)
        self.assertEqual(result.status, "ok")
        self.assertEqual(self.records("tool_result")[-1]["status"], "ok")
        self.assertEqual(len(self.records("kill_switch")), 1)
        self.assertEqual((await agent.call("open_ticket", {}, state)).status, "cancelled")
        self.assertEqual(self.done, ["moved"])

    async def test_slow_tool_times_out(self):
        async def slow(args):
            await asyncio.sleep(30)
        self.registry.add(ToolSpec("open_ticket", slow, {}, changes_state=True))
        policy = replace(self.policy, limits={**self.policy.limits, "tool_timeout_s": 0.2})
        result = await self.agent(policy).call("open_ticket", {}, self.state())
        self.assertEqual(result.status, "error")


class TraceTests(Harness):
    def write_three(self):
        for kind in ("run_started", "tool_call", "run_finished"):
            self.trace.write(kind, {"tool": "check_auth"})
        return self.trace.path.read_text(encoding="utf-8").splitlines()

    def rewrite(self, lines):
        self.trace.path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")
        return verify(self.trace.path)

    def test_intact_trace_verifies(self):
        self.write_three()
        result = verify(self.trace.path)
        self.assertEqual((result.ok, result.records, result.complete), (True, 3, True))

    def test_edited_removed_and_reordered_lines_are_found(self):
        lines = self.write_three()
        edited = json.loads(lines[1])
        edited["payload"]["tool"] = "something_else"
        self.assertIn("changed", self.rewrite([lines[0], json.dumps(edited), lines[2]]).problem)
        self.assertFalse(self.rewrite([lines[0], lines[2]]).ok)
        self.assertFalse(self.rewrite([lines[1], lines[0], lines[2]]).ok)
        self.assertFalse(self.rewrite([lines[0], "not json"]).ok)

    def test_a_cut_off_trace_is_reported_incomplete(self):
        result = self.rewrite(self.write_three()[:2])
        self.assertEqual((result.ok, result.complete), (True, False))

    def test_two_runs_never_share_a_trace(self):
        self.write_three()
        with self.assertRaises(FileExistsError):
            TraceWriter(self.trace.path, "run-2")

    def test_a_broken_monitor_does_not_stop_a_run(self):
        def explode(record):
            raise RuntimeError("monitor crashed")
        TraceWriter(self.root / "other.jsonl", "run-2", listener=explode).write("run_started")


if __name__ == "__main__":
    unittest.main()
