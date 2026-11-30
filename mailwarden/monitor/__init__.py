"""A page on this computer showing what the agent is doing, with the kill switch.

It listens on 127.0.0.1 only. Changes need a random token that only the page holds,
and requests addressed to any other host name are refused.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..actions import undo
from ..agent.assist import remove_drafts
from ..demo import write_feed, write_samples
from ..intake import MAX_BODY, deliver, signature_ok, texts_from
from ..killswitch import KillSwitch
from ..mail.mailbox import Mailbox, MailboxError
from ..memory import Memory
from ..policy import load_policy
from ..sandbox import TOOL as SANDBOX_TOOL, review_text
from ..store import Store
from ..trace import describe, read_trace, verify

PAGE = Path(__file__).with_name("page.html")
RUNS_SHOWN = 20
_ID = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def run_summary(path: Path) -> dict | None:
    summary = {"run_id": path.stem, "message_id": "", "sender": "", "reason": "", "status": "running", "verdict": "",
               "score": 0, "steps": []}
    try:
        for record in read_trace(path):
            payload = record.get("payload", {})
            summary["steps"].append(describe(record))
            if record["type"] == "run_started":
                summary["message_id"] = payload.get("message_id", "approval")
                summary["reason"] = payload.get("reason", "")
            elif record["type"] == "parsed":
                summary["sender"] = payload.get("sender", "")
            elif record["type"] == "verifier_result":
                summary["verdict"], summary["score"] = payload.get("verdict", ""), payload.get("score", 0)
            elif (record["type"] == "tool_result" and payload.get("tool") == SANDBOX_TOOL
                  and payload.get("status") == "ok"):
                summary["sandbox_status"] = payload["data"]["status"]
                if summary["sandbox_status"] == "recorded" and payload["data"]["score"] is not None:
                    summary["verdict"], summary["score"] = payload["data"]["verdict"], payload["data"]["score"]
            elif record["type"] == "run_finished":
                summary["status"] = payload.get("status", "done")
                if summary["status"] in ("halted", "failed"):
                    summary["verdict"] = ""
    except (OSError, ValueError, KeyError):  # a line may be part way through being written
        pass
    return summary if summary["steps"] else None


class Monitor:
    def __init__(self, state_dir: Path | str, mail_dir: Path | str, approve, *, model: str = "") -> None:
        self.state_dir, self.mail_dir = Path(state_dir), Path(mail_dir)
        self.approve = approve  # the same function the command line uses
        self.model = model
        self.store = Store(self.state_dir)
        self.switch = KillSwitch(self.state_dir)
        self.token = secrets.token_urlsafe(24)
        self._lock = threading.Lock()

    def state(self) -> dict:
        traces = sorted((self.state_dir / "traces").glob("*.jsonl"),
                        key=lambda p: p.stat().st_mtime_ns, reverse=True)[:RUNS_SHOWN]
        approvals = [{"id": a["id"], "tool": a["tool"],
                      "target": a["args"].get("indicator") or a["args"].get("message_id", ""),
                      "attachment": a["args"].get("attachment_id", ""),
                      "why": ", ".join(e["title"] for e in a["evidence"]) or "requested"}
                     for a in self.store.approvals("pending")]
        reversible = [{"token": u["token"], "tool": u["tool"], "message_id": u["args"]["message_id"]}
                      for u in self.store.undo_entries()]
        return {"stopped": self.switch.engaged(), "model": self.model, "spent_today": self.store.spent_today(),
                "daily_limit": load_policy().limits["max_usd_per_day"],
                "runs": [s for s in map(run_summary, traces) if s], "approvals": approvals, "undo": reversible}

    def report(self, run_id: str) -> str | None:
        if not _ID.fullmatch(run_id):
            return None
        path = self.state_dir / "reports" / f"{run_id}.md"
        if path.is_file():
            return path.read_text(encoding="utf-8")
        if not run_id.startswith("approval-"):
            return None
        trace = self.state_dir / "traces" / f"{run_id}.jsonl"
        result = verify(trace)
        if not result.ok or not result.complete:
            return None
        try:
            records = iter(read_trace(trace))
            start = next(records)["payload"]
            if start.get("reason") != "sandbox_review":
                return None
            for record in records:
                item = record["payload"]
                if record["type"] == "tool_result" and item.get("tool") == SANDBOX_TOOL:
                    if item.get("status") == "ok":
                        return review_text(item["data"], start["source_run"])
                    return "Sandbox review could not complete. See the trace for details."
        except (OSError, ValueError, KeyError, StopIteration):
            return None
        return None

    def trace_status(self, run_id: str) -> dict | None:
        path = self.state_dir / "traces" / f"{run_id}.jsonl"
        if not _ID.fullmatch(run_id) or not path.is_file():
            return None
        result = verify(path)
        return {"ok": result.ok, "complete": result.complete,
                "records": result.records, "problem": result.problem}

    def act(self, action: str, value: str) -> tuple[bool, str]:
        if action == "stop":
            self.switch.engage("monitor_button", "Stop pressed on the monitor")
            return True, "stopped"
        if action == "resume":
            self.switch.release()
            return True, "resumed"
        with self._lock:  # one change at a time
            if action in ("demo", "demo-feed") and not value:
                if self.switch.engaged():
                    return False, "The kill switch is on. Resume first."
                try:
                    if action == "demo":
                        count = write_samples(self.mail_dir, overwrite=False)
                        return bool(count), (f"Added {count} sample messages to the inbox." if count
                                             else "The sample messages are already in the inbox or quarantine.")
                    write_feed(self.state_dir, overwrite=False)
                    return True, "Added the sample threat feed."
                except FileExistsError:
                    return False, "The sample threat feed file already exists."
                except OSError:
                    return False, "Could not write the sample data. Check the mailbox and state folders."
            if action == "approve" and value.isdigit():
                entry = self.store.approval(int(value))
                said = io.StringIO()
                with contextlib.redirect_stdout(said):
                    code = self.approve(int(value), self.state_dir, Mailbox(self.mail_dir), self.store, self.switch)
                if code == 0 and entry and entry["tool"] == SANDBOX_TOOL:
                    return True, "Sandbox review complete. Select it in run history."
                return code == 0, said.getvalue().strip()
            if action == "reject" and value.isdigit():
                done = self.store.move(int(value), "pending", "rejected", "rejected on the monitor")
                return done, "rejected" if done else "That request is not waiting."
            if action == "undo" and _ID.match(value):
                if self.switch.engaged():
                    return False, "The kill switch is on. Resume first."
                try:
                    return True, undo(value, Mailbox(self.mail_dir), self.store, Memory(self.state_dir),
                                      lambda message: remove_drafts(message, self.state_dir))
                except (ValueError, MailboxError) as error:
                    return False, f"Not undone: {error}."
        return False, "Unknown request."

    def server(self, port: int = 8765) -> ThreadingHTTPServer:
        monitor = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code: int, body: bytes, kind: str, extra: dict | None = None):
                self.send_response(code)
                for name, value in {"Content-Type": kind, "Content-Length": str(len(body)),
                                    "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                    "Referrer-Policy": "no-referrer", **(extra or {})}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def _json(self, code: int, value: dict):
                self._send(code, json.dumps(value).encode(), "application/json")

            def _local(self) -> bool:
                # Stops another website from reaching the monitor through a name that points here.
                port = self.server.server_address[1]
                return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

            def do_GET(self):
                if not self._local():
                    return self._json(403, {"error": "wrong host"})
                if self.path == "/":
                    nonce = secrets.token_urlsafe(12)
                    page = PAGE.read_text(encoding="utf-8").replace("__TOKEN__", monitor.token).replace("__NONCE__", nonce)
                    policy = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                              "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
                    return self._send(200, page.encode(), "text/html; charset=utf-8",
                                      {"Content-Security-Policy": policy})
                if self.path == "/api/state":
                    return self._json(200, monitor.state())
                if self.path.startswith("/api/report/"):
                    text = monitor.report(self.path.rsplit("/", 1)[1])
                    return self._json(200, {"text": text}) if text else self._json(404, {"error": "no report"})
                if self.path.startswith("/api/trace/"):
                    result = monitor.trace_status(self.path.rsplit("/", 1)[1])
                    return self._json(200, result) if result else self._json(404, {"error": "no trace"})
                self._json(404, {"error": "not found"})

            def _intake(self):
                secret = os.environ.get("MAILWARDEN_INTAKE_SECRET", "")
                if not secret:
                    return self._json(404, {"error": "not found"})
                length = self.headers.get("Content-Length", "")
                if not length.isdigit() or int(length) > MAX_BODY:
                    return self._json(413, {"error": "too large"})
                body = self.rfile.read(int(length))
                if not signature_ok(secret, body, self.headers.get("X-Hub-Signature-256", "")):
                    return self._json(403, {"error": "bad signature"})
                texts = texts_from(body)
                for text in texts:
                    deliver(text, monitor.mail_dir)
                self._json(200, {"accepted": len(texts)})

            def do_POST(self):
                if self.path == "/intake/forward" and self._local():
                    return self._intake()
                given = self.headers.get("X-Mailwarden-Token", "")
                if not self._local() or not secrets.compare_digest(given.encode(), monitor.token.encode()):
                    return self._json(403, {"error": "not allowed"})
                parts = self.path.strip("/").split("/")
                if len(parts) not in (2, 3) or parts[0] != "api":
                    return self._json(404, {"error": "not found"})
                done, message = monitor.act(parts[1], parts[2] if len(parts) == 3 else "")
                self._json(200 if done else 409, {"message": message} if done else {"error": message})

        class Server(ThreadingHTTPServer):
            # On Windows "reuse" lets a second program share the port, and a person could then
            # be pressing the stop button of the wrong agent. A busy port must be an error.
            allow_reuse_address = os.name != "nt"

        # Only a container sets another address; its port is then published to this computer alone.
        return Server((os.environ.get("MAILWARDEN_MONITOR_BIND", "127.0.0.1"), port), Handler)


def start(monitor: Monitor, port: int) -> ThreadingHTTPServer:
    """Serve in the background."""
    server = monitor.server(port)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
