"""Review a hash-matched synthetic sandbox recording after operator approval."""

from __future__ import annotations

import hashlib
import json
import os
from tempfile import NamedTemporaryFile
import re
from pathlib import Path

from .checks.attachments import PER_MESSAGE, analyse_one
from .mail.mailbox import Mailbox, MailboxError
from .mail.parse import ParsedMessage, parse_message
from .models import Evidence, ToolResult
from .tools import ToolSpec
from .trace import read_trace, verify
from .agent.verdict import DANGEROUS, LABEL

TOOL = "run_in_sandbox"
DEMO_ATTACHMENT = b"// harmless placeholder for the demonstration\n"
_DEMO_HASH = hashlib.sha256(DEMO_ATTACHMENT).hexdigest()
_EXECUTION_FINDINGS = {"program", "runnable", "double_extension", "macros", "archive_runnable", "pdf_active"}
_RECORDED_FINDING = "The simulated session recorded an unexpected child process."
_RECORDED_POINTS = 20
MAX_REPORT_BYTES = 8192
_FINDINGS = {
    "malware_detected": "The external sandbox reported a malware detection.",
    "unexpected_child_process": "The external sandbox reported an unexpected child process.",
    "unexpected_network_activity": "The external sandbox reported unexpected network activity.",
}


class SandboxResults:
    """A local handoff folder for completed results from an operator-managed sandbox."""

    def __init__(self, state_dir: Path) -> None:
        self.folder = state_dir / "sandbox-results"
        self.marker = self.folder / ".connected"

    def connected(self) -> bool:
        return self.marker.is_file()

    def set_connected(self, connected: bool) -> None:
        if connected:
            self.folder.mkdir(parents=True, exist_ok=True)
            self.marker.touch()
        else:
            self.marker.unlink(missing_ok=True)

    @staticmethod
    def decode(body: bytes) -> dict:
        try:
            data = json.loads(body)
            if not isinstance(data, dict) or set(data) != {"sha256", "findings"}:
                raise ValueError()
            digest, findings = data["sha256"], data["findings"]
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError()
            if (not isinstance(findings, list) or len(findings) > len(_FINDINGS)
                    or any(not isinstance(item, str) or item not in _FINDINGS for item in findings)):
                raise ValueError()
        except (ValueError, RecursionError):
            raise ValueError("Use a JSON report with a lowercase SHA-256 and supported finding codes.") from None
        return {"sha256": digest, "findings": list(dict.fromkeys(findings))}

    def import_report(self, body: bytes) -> str:
        data = self.decode(body)
        digest = data["sha256"]
        with NamedTemporaryFile(dir=self.folder, suffix=".tmp", delete=False) as handle:
            temporary = Path(handle.name)
            try:
                handle.write(json.dumps(data).encode("utf-8"))
                handle.close()
                os.replace(temporary, self.folder / f"{digest}.json")
            finally:
                temporary.unlink(missing_ok=True)
        return digest

    def report(self, digest: str) -> dict | None:
        if not self.connected() or not re.fullmatch(r"[0-9a-f]{64}", digest):
            return None
        path = self.folder / f"{digest}.json"
        if path.is_symlink() or not path.is_file():
            return None
        try:
            with path.open("rb") as handle:
                raw = handle.read(MAX_REPORT_BYTES + 1)
            data = self.decode(raw) if len(raw) <= MAX_REPORT_BYTES else None
            return data if data and data["sha256"] == digest else None
        except (OSError, ValueError):
            return None

    def status(self, digest: str) -> str:
        if digest == _DEMO_HASH:
            return "demo"
        if not self.connected():
            return "disconnected"
        return "ready" if self.report(digest) is not None else "waiting"


def eligible(evidence: Evidence, attachment_id: str) -> bool:
    prefix = f"file.{attachment_id}."
    return (evidence.id.startswith(prefix) and evidence.id[len(prefix):] in _EXECUTION_FINDINGS
            and evidence.kind == "observed" and evidence.source == "static_analysis"
            and evidence.section == "attachments" and evidence.status == "present"
            and evidence.weight == "strong" and evidence.direction == "raises_risk")


def sandbox_request(message: ParsedMessage, evidence: dict[str, Evidence]) -> dict | None:
    """Offer one review per investigation, for the first qualifying attachment."""
    for attachment in message.attachments[:PER_MESSAGE]:
        cited = [item.id for item in evidence.values() if eligible(item, attachment.id)]
        if cited:
            return {"message_id": message.id, "attachment_id": attachment.id,
                    "sha256": attachment.sha256, "evidence_ids": cited}
    return None


def original_verdict(traces: Path, run_id: str) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", run_id):
        return {}
    path = traces / f"{run_id}.jsonl"
    if not verify(path).ok:
        return {}
    try:
        for item in read_trace(path):
            if item["type"] == "verifier_result":
                return item["payload"]
    except (OSError, ValueError):
        pass
    return {}


def sandbox_tool(mailbox: Mailbox, baseline: dict | None = None,
                 results: SandboxResults | None = None) -> ToolSpec:
    def review(args):
        try:
            message = parse_message(mailbox.read(args["message_id"]))
        except MailboxError:
            return ToolResult("error", {"reason": "The original message is unavailable."})
        attachment = next((item for item in message.attachments[:PER_MESSAGE]
                           if item.id == args["attachment_id"] and item.sha256 == args["sha256"]), None)
        if attachment is None:
            return ToolResult("error", {"reason": "The approved attachment no longer matches."})
        if not any(code in _EXECUTION_FINDINGS and weight == "strong"
                   for code, _, weight in analyse_one(attachment)):
            return ToolResult("error", {"reason": "No qualifying attachment evidence remains."})

        base_score = (baseline or {}).get("score")
        verdict = (baseline or {}).get("verdict", "")
        recorded = attachment.sha256 == _DEMO_HASH
        external = results.report(attachment.sha256) if not recorded and results else None
        if not recorded and external is None and results and results.connected():
            return ToolResult("error", {"reason": "The external sandbox report is unavailable."})
        findings = [_FINDINGS[item] for item in external["findings"]] if external else []
        points = _RECORDED_POINTS if recorded else min(30, 15 * len(findings))
        score = min(100, base_score + points) if isinstance(base_score, int) else None
        status = "recorded" if recorded else "external_report" if external else "no_sandbox_connected"
        data = {"status": status, "attachment_id": attachment.id, "sha256": attachment.sha256,
                "original_score": base_score, "score": score,
                "verdict": "dangerous" if points and score is not None and score >= DANGEROUS else verdict,
                "finding": _RECORDED_FINDING if recorded else " ".join(findings)}
        return ToolResult("ok", data)

    return ToolSpec(TOOL, review, {"message_id": str, "attachment_id": str, "sha256": str, "evidence_ids": list})


def review_text(data: dict, source_run: str) -> str:
    lines = ["# Attachment sandbox review", "", f"Original run: {source_run}",
             f"Attachment: {data['attachment_id']}", f"SHA-256: {data['sha256']}", ""]
    if data["status"] == "recorded":
        lines += ["Recorded result from a simulated demo session.", data["finding"]]
    elif data["status"] == "external_report":
        lines += ["Imported external sandbox report.",
                  data["finding"] or "The report contains no supported findings. This result is inconclusive."]
    else:
        lines += ["No sandbox connected. No behavior was observed."]
    if data["score"] is not None:
        lines += ["", f"Risk score: {data['original_score']} → {data['score']} of 100"]
        if data["verdict"] in LABEL:
            lines.append(f"Reviewed verdict: {LABEL[data['verdict']]}")
    else:
        lines += ["", "Original score unavailable. No revised score was calculated."]
    lines += ["", "The original report and mailbox actions remain in effect."]
    return "\n".join(lines)
