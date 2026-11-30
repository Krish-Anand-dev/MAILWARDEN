"""Review a hash-matched synthetic sandbox recording after operator approval."""

from __future__ import annotations

import hashlib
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


def sandbox_tool(mailbox: Mailbox, baseline: dict | None = None) -> ToolSpec:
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
        score = min(100, base_score + (_RECORDED_POINTS if recorded else 0)) if isinstance(base_score, int) else None
        data = {"status": "recorded" if recorded else "no_sandbox_connected",
                "attachment_id": attachment.id, "sha256": attachment.sha256,
                "original_score": base_score, "score": score,
                "verdict": "dangerous" if recorded and score is not None and score >= DANGEROUS else verdict,
                "finding": _RECORDED_FINDING if recorded else ""}
        return ToolResult("ok", data)

    return ToolSpec(TOOL, review, {"message_id": str, "attachment_id": str, "sha256": str, "evidence_ids": list})


def review_text(data: dict, source_run: str) -> str:
    lines = ["# Attachment sandbox review", "", f"Original run: {source_run}",
             f"Attachment: {data['attachment_id']}", f"SHA-256: {data['sha256']}", ""]
    if data["status"] == "recorded":
        lines += ["Recorded result from a simulated demo session.", data["finding"]]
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
