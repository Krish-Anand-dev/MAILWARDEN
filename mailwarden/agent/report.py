"""The report for one message, and the verifier that stops unsupported claims.

A report never quotes the email. Every reason in it points at an evidence id.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import Evidence, ToolResult
from ..tools import ToolSpec
from .verdict import LABEL, Verdict

# Which findings support which MITRE ATT&CK technique.
TECHNIQUES = (
    ("T1566.001", "Spearphishing attachment", r"file\.a\d+\.(?!calendar)"),
    ("T1566.002", "Spearphishing link", r"url\.(?:mismatch|lookalike|credentials|ip_host|form)"),
    ("T1656", "Impersonation", r"sender\.(?:lookalike|display_name|name_address)"),
    ("T1027", "Obfuscated information", r"content\.(?:invisible_characters|hidden_instructions)"),
    ("T1598", "Phishing for information", r"ai\.sensitive_request"),
)
NEXT_STEP = {
    "dangerous": "Do not open it, click anything or reply.",
    "suspicious": "Check with the sender through a channel you already know before acting on it.",
    "needs_review": "A person should look at this: not everything could be checked.",
    "no_threat_found": "Nothing risky was found. That is not a guarantee that it is safe.",
}


def map_attack(evidence_ids: list[str]) -> list[dict]:
    found = []
    for technique, name, pattern in TECHNIQUES:
        support = [i for i in evidence_ids if re.match(pattern, i)]
        if support:
            found.append({"technique": technique, "name": name, "evidence_ids": support})
    return found


def attack_tool(evidence: dict[str, Evidence]) -> ToolSpec:
    def handler(args):
        known = [i for i in args["evidence_ids"] if i in evidence and evidence[i].direction == "raises_risk"]
        return ToolResult("ok", {"techniques": map_attack(known)})
    return ToolSpec("map_attack", handler, {"evidence_ids": list})


def verify_claims(claims: list[dict], evidence: dict[str, Evidence]) -> tuple[list[dict], list[dict]]:
    """(supported, dropped). A claim stands only if every id it cites exists."""
    supported, dropped = [], []
    for claim in claims:
        ids = claim.get("evidence_ids") or []
        (supported if ids and all(i in evidence for i in ids) else dropped).append(claim)
    return supported, dropped


def claims_from(verdict: Verdict, evidence: dict[str, Evidence]) -> list[dict]:
    return [{"text": evidence[i].title, "evidence_ids": [i]} for i in verdict.reasons if i in evidence]


def _line(item: Evidence) -> str:
    detail = f": {item.detail}" if item.detail else ""
    source = " (AI opinion)" if item.kind == "ai_inferred" else ""
    return f"- {item.title}{detail}{source} `[{item.id}]`"


def build(run: dict, verdict: Verdict, evidence: dict[str, Evidence], claims: list[dict]) -> tuple[str, dict]:
    reasons = [_line(evidence[c["evidence_ids"][0]]) for c in claims] or ["- Nothing risky was found."]
    unchecked = [_line(evidence[i]) for i in verdict.unchecked] or ["- Nothing."]
    done = [f"- {a['tool']}: {a['status']}" + (f" (undo: `{a['undo']}`)" if a.get("undo") else "")
            + (f" (approval request {a['approval_id']})" if a.get("approval_id") else "")
            + (f": {a['result'].replace('_', ' ')}" if a.get("result") else "")
            + (f", {a['when']}" if a.get("when") else "")
            + (f" (draft not sent: `outputs/drafts/{a['draft']}`)" if a.get("draft") else "")
            for a in run["actions"]] or ["- Nothing."]
    attack = [f"- {t['technique']} {t['name']}" for t in run["techniques"]] or ["- None."]
    guidance = NEXT_STEP[verdict.label]
    if verdict.label == "dangerous":
        quarantined = any(a["tool"] == "quarantine_message" and a["status"] == "ok" for a in run["actions"])
        if quarantined:
            guidance += " It is in quarantine and can be moved back."
        else:
            guidance += " Mailwarden could not confirm quarantine. Check the action results below."
    text = "\n".join([
        f"# {LABEL[verdict.label]}: score {verdict.score} of 100", "",
        guidance, "",
        f"Message `{run['message_id']}` from `{run['sender_domain'] or 'unknown'}`", "",
        "## Why", *reasons, "", "## What was done", *done, "", "## What could not be checked", *unchecked, "",
        "## ATT&CK techniques", *attack, "", "## This run",
        f"- Run `{run['run_id']}`, model `{run['model']}`, estimated cost ${run['cost_usd']:.5f}",
        f"- Checks run: {', '.join(run['checks']) or 'none'}",
        f"- Status: {run['status']}", f"- Trace: `{run['trace']}`", ""])
    data = {**run, "verdict": verdict.label, "score": verdict.score, "claims": claims,
            "evidence": [e.to_dict() for e in evidence.values()]}
    return text, data


def report_tool(folder: Path, pending: dict[str, tuple[str, dict]]) -> ToolSpec:
    """Writes a report the agent has already built; the planner cannot supply its content."""
    async def handler(args):
        found = pending.get(args["run_id"])
        if not found:
            return ToolResult("error", {"reason": "there is no report for that run"})
        folder.mkdir(parents=True, exist_ok=True)
        text, data = found
        (folder / f"{args['run_id']}.md").write_text(text, encoding="utf-8", newline="\n")
        (folder / f"{args['run_id']}.json").write_text(json.dumps(data, indent=1), encoding="utf-8", newline="\n")
        return ToolResult("ok", {"report": f"reports/{args['run_id']}.md"})
    return ToolSpec("write_report", handler, {"run_id": str}, changes_state=True)
