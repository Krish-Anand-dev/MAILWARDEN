"""Operator commands: stop, resume, status, approve, undo, and checking a trace."""

from __future__ import annotations

import argparse
import asyncio
import sys
import uuid
from pathlib import Path

from .actions import action_tools, undo
from .dispatcher import Dispatcher
from .killswitch import KillSwitch
from .mail.mailbox import Mailbox, MailboxError
from .policy import Gate, RunState, load_policy
from .store import Store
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
    if entry["status"] == "pending" and not store.move(approval_id, "pending", "approved", "approved by operator"):
        print(f"Request {approval_id} is not waiting.")
        return 1
    run_id = f"approval-{approval_id}-{uuid.uuid4().hex[:6]}"
    trace = TraceWriter(state_dir / "traces" / f"{run_id}.jsonl", run_id)
    trace.write("run_started", {"reason": f"operator approved request {approval_id}"})
    registry = ToolRegistry(action_tools(mailbox, store, state_dir / "outputs"))
    agent = Dispatcher(Gate(load_policy(), registry, switch), store, trace)
    result = asyncio.run(agent.execute_approved(approval_id, RunState(run_id, stage="acting")))
    trace.write("run_finished", {"status": result.status})
    if result.status == "ok":
        print(f"Done: {entry['tool']}. Trace: {trace.path}")
        return 0
    print(f"Not done: {result.data.get('reason', result.status)}")
    return 1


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
            print(undo(args.token, Mailbox(args.mail), store))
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
