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
from tempfile import NamedTemporaryFile
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..actions import undo
from ..agent.assist import remove_drafts
from ..demo import write_feed, write_samples
from ..intake import MAX_BODY, deliver, signature_ok, texts_from
from ..killswitch import KillSwitch
from ..mail.mailbox import Mailbox, MailboxError, message_id
from ..mail.parse import MAX_BYTES
from ..memory import Memory
from ..policy import load_policy
from ..sandbox import MAX_REPORT_BYTES, TOOL as SANDBOX_TOOL, SandboxResults, review_text
from ..store import Store
from ..trace import describe, read_trace, verify
from .auth import OwnerAccess, cookie

PAGE = Path(__file__).with_name("page.html")
LOGIN = Path(__file__).with_name("login.html")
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
                if summary["sandbox_status"] in ("recorded", "external_report") and payload["data"]["score"] is not None:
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
        self.owner = OwnerAccess(self.store)
        self.sandbox = SandboxResults(self.state_dir)
        self.token = secrets.token_urlsafe(24)
        self._lock = threading.Lock()

    def history(self, before: str = "") -> dict | None:
        # Run IDs break timestamp ties. A cursor keeps a new run from shifting an older page.
        traces = []
        for path in (self.state_dir / "traces").glob("*.jsonl"):
            try:
                traces.append((path.stat().st_mtime_ns, path.stem, path))
            except FileNotFoundError:
                continue
        traces.sort(reverse=True)
        if before:
            cursor = next((i for i, (_, run_id, _) in enumerate(traces) if run_id == before), None)
            if cursor is None:
                return None
            traces = traces[cursor + 1:]
        page = traces[:RUNS_SHOWN]
        runs = [run for run in (run_summary(path) for _, _, path in page) if run]
        return {"runs": runs, "next": page[-1][1] if len(traces) > RUNS_SHOWN else ""}

    def run(self, run_id: str) -> dict | None:
        if not _ID.fullmatch(run_id):
            return None
        return run_summary(self.state_dir / "traces" / f"{run_id}.jsonl")

    def queue_mail(self, raw: bytes) -> dict:
        key = message_id(raw)
        with self._lock:
            existing = self.store.message_run(key)
            if existing:
                if existing["status"] == "processing":
                    return {"message_id": key, "message": "This email is already being checked."}
                return {"message_id": key, "run_id": existing["run_id"], "message": "This email already has a run."}
            inbox = Mailbox(self.mail_dir).root / "inbox"
            target = inbox / f"upload-{key}.eml"
            if not target.exists():
                with NamedTemporaryFile(dir=inbox, suffix=".tmp", delete=False) as handle:
                    temporary = Path(handle.name)
                    try:
                        handle.write(raw)
                        handle.close()
                        os.replace(temporary, target)
                    finally:
                        temporary.unlink(missing_ok=True)
            return {"message_id": key, "message": "Email queued. The report will open when the check finishes."}

    def state(self) -> dict:
        history = self.history()
        approvals = [{"id": a["id"], "tool": a["tool"],
                      "target": a["args"].get("indicator") or a["args"].get("message_id", ""),
                      "attachment": a["args"].get("attachment_id", ""),
                      "sha256": a["args"].get("sha256", ""),
                      "sandbox_status": self.sandbox.status(a["args"]["sha256"]) if a["tool"] == SANDBOX_TOOL else "",
                      "why": ", ".join(e["title"] for e in a["evidence"]) or "requested"}
                     for a in self.store.approvals("pending")]
        reversible = [{"token": u["token"], "tool": u["tool"], "message_id": u["args"]["message_id"]}
                      for u in self.store.undo_entries()]
        return {"stopped": self.switch.engaged(), "model": self.model, "spent_today": self.store.spent_today(),
                "daily_limit": load_policy().limits["max_usd_per_day"],
                **history, "approvals": approvals, "undo": reversible,
                "sandbox_connected": self.sandbox.connected()}

    def report(self, run_id: str) -> str | None:
        if not _ID.fullmatch(run_id):
            return None
        path = self.state_dir / "reports" / f"{run_id}.md"
        if path.is_file():
            return path.read_text(encoding="utf-8")
        trace = self.state_dir / "traces" / f"{run_id}.jsonl"
        result = verify(trace)
        if not result.ok or not result.complete:
            return None
        try:
            records = iter(read_trace(trace))
            start = next(records)["payload"]
            if start.get("reason") != "sandbox_review":
                summary = self.run(run_id)
                if not summary:
                    return None
                status = summary["status"]
                if status == "halted":
                    note = "The kill switch interrupted this investigation. Resume the agent to continue processing."
                elif status == "failed":
                    note = "The investigation ended with an error. See Live trace for the recorded failure."
                elif run_id.startswith("approval-"):
                    note = "This run records an operator decision. See Live trace for the action and result."
                else:
                    note = "The full report was unavailable. See Live trace for the checks and actions that completed."
                return f"# Run summary\n\n{note}\n\nRun: {run_id}\nStatus: {status}"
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
            if action == "sandbox" and value in ("connect", "disconnect"):
                try:
                    self.sandbox.set_connected(value == "connect")
                    return True, "Sandbox results folder connected." if value == "connect" else "Sandbox results folder disconnected."
                except OSError:
                    return False, "Could not update the sandbox results folder."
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

            def _json(self, code: int, value: dict, extra: dict | None = None):
                self._send(code, json.dumps(value).encode(), "application/json", extra)

            def _signed_in(self) -> bool:
                return monitor.owner.authenticated(self.headers.get("Cookie", ""))

            def _limited_body(self, maximum: int) -> bytes | None:
                length = self.headers.get("Content-Length", "")
                if not re.fullmatch(r"[0-9]{1,9}", length) or not 0 < int(length) <= maximum:
                    self._json(400 if length == "0" else 413, {"error": "The request is empty or too large."})
                    return None
                self.connection.settimeout(10)
                try:
                    body = self.rfile.read(int(length))
                except OSError:
                    body = b""
                if len(body) != int(length):
                    self._json(400, {"error": "The request was incomplete."})
                    return None
                return body

            def _sign_in(self, register: bool):
                given = self.headers.get("X-Mailwarden-Token", "")
                if not secrets.compare_digest(given.encode(), monitor.owner.login_token.encode()):
                    return self._json(403, {"error": "Reload the page and try again."})
                body = self._limited_body(2048)
                if body is None:
                    return
                try:
                    credentials = json.loads(body)
                    email, password = credentials["email"], credentials["password"]
                    if not isinstance(email, str) or not isinstance(password, str):
                        raise ValueError()
                except (ValueError, KeyError, TypeError, RecursionError):
                    return self._json(400, {"error": "Enter an email address and password."})
                status, value = monitor.owner.sign_in(email, password, register=register)
                if status != 200:
                    return self._json(status, {"error": value})
                return self._json(200, {"message": "Signed in."}, {"Set-Cookie": cookie(value)})

            def _local(self) -> bool:
                # Stops another website from reaching the monitor through a name that points here.
                port = self.server.server_address[1]
                return self.headers.get("Host", "") in (f"127.0.0.1:{port}", f"localhost:{port}")

            def do_GET(self):
                if not self._local():
                    return self._json(403, {"error": "wrong host"})
                if self.path == "/":
                    nonce = secrets.token_urlsafe(12)
                    signed_in = self._signed_in()
                    template = PAGE if signed_in else LOGIN
                    token = monitor.token if signed_in else monitor.owner.login_token
                    page = template.read_text(encoding="utf-8").replace("__TOKEN__", token).replace("__NONCE__", nonce)
                    if not signed_in:
                        page = page.replace("__ACCOUNT_MODE__", monitor.owner.mode())
                    policy = (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                              "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
                    return self._send(200, page.encode(), "text/html; charset=utf-8",
                                      {"Content-Security-Policy": policy})
                if not self._signed_in():
                    return self._json(401, {"error": "Sign in to view this workspace."})
                if self.path == "/api/state":
                    return self._json(200, monitor.state())
                url = urlsplit(self.path)
                if url.path == "/api/history":
                    before = parse_qs(url.query).get("before", [""])[0]
                    page = monitor.history(before) if not before or _ID.fullmatch(before) else None
                    return self._json(200, page) if page is not None else self._json(404, {"error": "History page unavailable."})
                if self.path.startswith("/api/run/"):
                    run = monitor.run(self.path.rsplit("/", 1)[1])
                    return self._json(200, run) if run else self._json(404, {"error": "Run unavailable."})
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
                if not self._local():
                    return self._json(403, {"error": "not allowed"})
                if self.path in ("/api/auth/register", "/api/auth/login"):
                    return self._sign_in(register=self.path.endswith("/register"))
                if not self._signed_in():
                    return self._json(401, {"error": "Sign in to view this workspace."})
                given = self.headers.get("X-Mailwarden-Token", "")
                if not secrets.compare_digest(given.encode(), monitor.token.encode()):
                    return self._json(403, {"error": "not allowed"})
                if self.path == "/api/auth/logout":
                    monitor.owner.sign_out()
                    return self._json(200, {"message": "Signed out."}, {"Set-Cookie": cookie("")})
                if self.path == "/api/sandbox/import":
                    body = self._limited_body(MAX_REPORT_BYTES)
                    if body is None:
                        return
                    try:
                        with monitor._lock:
                            if not monitor.sandbox.connected():
                                return self._json(409, {"error": "Connect the sandbox results folder first."})
                            digest = monitor.sandbox.import_report(body)
                        return self._json(200, {"message": "Sandbox report imported.", "sha256": digest})
                    except ValueError as error:
                        return self._json(400, {"error": str(error)})
                    except OSError:
                        return self._json(500, {"error": "Could not save the sandbox report."})
                if self.path == "/api/mail":
                    if monitor.switch.engaged():
                        return self._json(409, {"error": "Resume Mailwarden before checking another email."})
                    if self.headers.get("Content-Type") != "message/rfc822":
                        return self._json(415, {"error": "Select an .eml email file."})
                    body = self._limited_body(MAX_BYTES)
                    if body is None:
                        return
                    try:
                        return self._json(200, monitor.queue_mail(body))
                    except OSError:
                        return self._json(500, {"error": "Could not save the email to the inbox."})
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
