"""Operator commands: stop, resume, status, approvals, and checking a trace."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .killswitch import KillSwitch
from .store import Store
from .trace import describe, read_trace, verify


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mailwarden", description="Unattended email threat responder.")
    parser.add_argument("--state", default="data", help="folder for the agent's state (default: data)")
    commands = parser.add_subparsers(dest="command", required=True)
    stop = commands.add_parser("stop", help="halt everything now")
    stop.add_argument("reason", nargs="?", default="stopped by operator")
    commands.add_parser("resume", help="allow new runs again")
    commands.add_parser("status", help="show whether the agent may run and what is waiting")
    commands.add_parser("approvals", help="list actions waiting for a person")
    reject = commands.add_parser("reject", help="refuse a waiting action")
    reject.add_argument("id", type=int)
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
