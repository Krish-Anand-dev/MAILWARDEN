"""Operator commands: stop, resume, status, approve, undo, and checking a trace."""

from __future__ import annotations

import argparse
import asyncio
import sys
import uuid
from pathlib import Path

from .actions import action_tools, undo
from .agent.assist import remove_drafts
from .agent.loop import Agent
from .agent.models import ModelError, choose_model, load_env
from .dispatcher import Dispatcher
from .intake import deliver
from .killswitch import KillSwitch
from .mail.mailbox import Mailbox, MailboxError
from .demo import write_feed, write_samples
from .memory import Memory
from .monitor import Monitor, start as start_monitor
from .policy import Gate, RunState, load_policy
from .store import Store
from .sandbox import TOOL as SANDBOX_TOOL, SandboxResults, original_verdict, review_text, sandbox_tool
from .tools import ToolRegistry
from .trace import TraceWriter, describe, read_trace, verify


def approve(approval_id: int, state_dir: Path, mailbox: Mailbox, store: Store, switch: KillSwitch) -> int:
    """Approve a waiting action and carry it out, through the same gate as everything else."""
    if switch.engaged():
        print("The kill switch is on. Resume first.")
        return 1
    entry = store.approval(approval_id)
    if entry is None or entry["status"] not in ("pending", "approved"):
        print(f"Request {approval_id} is not waiting.")
        return 1
    results = SandboxResults(state_dir)
    if entry["tool"] == SANDBOX_TOOL and results.status(entry["args"]["sha256"]) == "waiting":
        print("Waiting for an external sandbox report that matches this attachment hash.")
        return 1
    if entry["status"] == "pending" and not store.move(approval_id, "pending", "approved", "approved by operator"):
        print(f"Request {approval_id} is not waiting.")
        return 1
    run_id = f"approval-{approval_id}-{uuid.uuid4().hex[:6]}"
    trace = TraceWriter(state_dir / "traces" / f"{run_id}.jsonl", run_id)
    is_sandbox = entry["tool"] == SANDBOX_TOOL
    started = {"reason": f"operator approved request {approval_id}"}
    specs = action_tools(mailbox, store, state_dir / "outputs")
    if is_sandbox:
        started = {"reason": "sandbox_review", "message_id": entry["args"]["message_id"], "source_run": entry["run_id"]}
        baseline = original_verdict(state_dir / "traces", entry["run_id"])
        specs.append(sandbox_tool(mailbox, baseline, results))
    trace.write("run_started", started)
    registry = ToolRegistry(specs)
    agent = Dispatcher(Gate(load_policy(), registry, switch), store, trace)
    result = asyncio.run(agent.execute_approved(approval_id, RunState(run_id, stage="acting")))
    trace.write("run_finished", {"status": result.status})
    if result.status == "ok":
        if is_sandbox:
            print(review_text(result.data, entry["run_id"]))
            print(f"Trace: {trace.path}")
        else:
            print(f"Done: {entry['tool']}. Trace: {trace.path}")
        return 0
    print(f"Not done: {result.data.get('reason', result.status)}")
    return 1


def run_agent(args) -> int:
    load_env()
    try:
        model = choose_model(args.mode)
    except ModelError as error:
        print(f"Cannot start: {error}.")
        return 1

    def show(record):
        print("  " + describe(record), flush=True)

    agent = Agent(Mailbox(args.mail), args.state, model, listener=None if args.quiet else show)
    agent.pace_s = max(0.0, min(args.pace, 5.0))
    if args.monitor:
        try:
            server = start_monitor(Monitor(args.state, args.mail, approve, model=model.name), args.port)
        except OSError as error:
            print(f"Cannot start the monitor on port {args.port}: {error}.")
            return 1
        print(f"Monitor: http://127.0.0.1:{server.server_address[1]}", flush=True)
    agent.switch.install_sigint()  # Ctrl+C stops everything and is written to the trace
    print(f"Mailwarden is watching {args.mail}/inbox with {model.name}. Ctrl+C or 'mailwarden stop' halts it.",
          flush=True)
    if agent.switch.engaged():
        print("The kill switch is on. Use: mailwarden resume")
        return 1

    async def go():
        if args.once:
            for outcome in await agent.drain():
                print(f"{outcome.message_id}: {outcome.verdict or outcome.status} ({outcome.score}) [{outcome.status}]")
            return
        watching = asyncio.ensure_future(agent.watch(notify=lambda line: print(line, flush=True)))
        while not (agent.switch.engaged() and agent.switch.details().get("by") == "sigint"):
            await asyncio.sleep(0.2)
        await asyncio.sleep(0.5)  # let the running step write its last records
        watching.cancel()

    asyncio.run(go())
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mailwarden", description="Unattended email threat responder.")
    parser.add_argument("--state", default="data", help="folder for the agent's state (default: data)")
    parser.add_argument("--mail", default="mailbox", help="mailbox folder (default: mailbox)")
    commands = parser.add_subparsers(dest="command", required=True)
    stop = commands.add_parser("stop", help="halt everything now")
    stop.add_argument("reason", nargs="?", default="stopped by operator")
    commands.add_parser("resume", help="allow new runs again")
    commands.add_parser("status", help="show whether the agent may run and what is waiting")
    commands.add_parser("approvals", help="list actions waiting for a person")
    for name, text in (("approve", "allow a waiting action and run it"), ("reject", "refuse a waiting action")):
        command = commands.add_parser(name, help=text)
        command.add_argument("id", type=int)
    reverse = commands.add_parser("undo", help="list reversible actions, or reverse one")
    reverse.add_argument("token", nargs="?")
    run = commands.add_parser("run", help="watch the inbox and handle new mail on its own")
    run.add_argument("--once", action="store_true", help="handle what is waiting, then exit")
    run.add_argument("--mode", choices=("auto", "offline", "live"), default="auto")
    run.add_argument("--quiet", action="store_true", help="show only results, not every step")
    run.add_argument("--monitor", action="store_true", help="also serve the live page with the stop button")
    run.add_argument("--port", type=int, default=8765, help="monitor port (default: 8765)")
    run.add_argument("--pace", type=float, default=0.0, help="seconds to pause between steps, for demonstrations")
    forward = commands.add_parser("forward", help="hand the agent a text message to investigate")
    forward.add_argument("text")
    demo = commands.add_parser("demo", help="put made-up sample mail in the inbox")
    demo.add_argument("--feed", action="store_true", help="add the threat feed that sends the agent back to old mail")
    for name, text in (("verify", "check a trace has not been altered"), ("replay", "print a run's timeline")):
        command = commands.add_parser(name, help=text)
        command.add_argument("trace", type=Path)
    args = parser.parse_args(argv)

    if args.command in ("verify", "replay"):
        result = verify(args.trace)
        if args.command == "replay" and result.ok:
            for record in read_trace(args.trace):
                print(describe(record))
        if not result.ok:
            print(f"BROKEN: {result.problem}")
            return 1
        ending = "complete" if result.complete else "no closing record, so the run was cut off or lines are missing"
        print(f"OK: {result.records} records, chain intact, {ending}")
        return 0

    switch = KillSwitch(args.state)
    if args.command == "stop":
        switch.engage("cli", args.reason)
        print("Stopped. Nothing will run until you use: mailwarden resume")
        return 0
    if args.command == "resume":
        switch.release()
        print("Resumed. New runs may start.")
        return 0

    if args.command == "run":
        return run_agent(args)
    if args.command == "forward":
        print(f"Forwarded as {deliver(args.text, args.mail)}. A running agent will pick it up.")
        return 0
    if args.command == "demo":
        if args.feed:
            write_feed(args.state)
            print("Threat feed added. A running agent will re-check older mail.")
        else:
            print(f"{write_samples(args.mail)} sample messages placed in {args.mail}/inbox.")
        return 0

    store = Store(args.state)
    if args.command == "approve":
        return approve(args.id, Path(args.state), Mailbox(args.mail), store, switch)
    if args.command == "undo":
        if not args.token:
            for entry in store.undo_entries():
                print(f"{entry['token']}: {entry['tool']} {entry['args']['message_id']} ({entry['how']})")
            if not store.undo_entries():
                print("Nothing to undo.")
            return 0
        try:
            print(undo(args.token, Mailbox(args.mail), store, Memory(args.state),
                       lambda message: remove_drafts(message, Path(args.state))))
            return 0
        except (ValueError, MailboxError) as error:
            print(f"Not undone: {error}.")
            return 1
    if args.command == "reject":
        if store.move(args.id, "pending", "rejected", "rejected by operator"):
            print(f"Request {args.id} rejected.")
            return 0
        print(f"Request {args.id} is not waiting.")
        return 1
    waiting = store.approvals("pending")
    if args.command == "status":
        print("STOPPED (kill switch on)" if switch.engaged() else "Ready")
        print(f"{len(waiting)} action(s) waiting for approval")
        return 0
    for entry in waiting:
        print(f"{entry['id']}: {entry['tool']} {entry['args']} (expires {entry['expires_at'][:16]} UTC)")
    if not waiting:
        print("Nothing is waiting.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
