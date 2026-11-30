"""Score the evidence and decide what to do. Plain code, so no message can talk it round.

The model's opinions are capped: on their own they can never reach "dangerous",
and nothing the model says can lower a score.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..models import Evidence

DANGEROUS, SUSPICIOUS = 65, 35
STRONG, WEAK, SECTION_CAP, AI_CAP = 35, 10, 45, 20
FLOORS = {"content.hidden_instructions": 70, "content.attached_instructions": 70,
          "content.orders_ai_for_secrets": 75, "memory.known_bad": 70, "image.attached_instructions": 70}
LABEL = {"dangerous": "Dangerous", "suspicious": "Suspicious",
         "needs_review": "Needs a person", "no_threat_found": "No threat found"}


@dataclass
class Verdict:
    label: str
    score: int
    reasons: list[str] = field(default_factory=list)  # evidence ids, most important first
    unchecked: list[str] = field(default_factory=list)  # evidence ids of what could not be checked


def judge(evidence: dict[str, Evidence], degraded: bool = False) -> Verdict:
    items = list(evidence.values())
    raising = [e for e in items if e.status == "present" and e.direction == "raises_risk"]
    solid = [e for e in raising if e.is_solid]
    sections: dict[str, int] = {}
    for item in solid:
        sections[item.section] = sections.get(item.section, 0) + (STRONG if item.weight == "strong" else WEAK)
    score = sum(min(points, SECTION_CAP) for points in sections.values())
    opinions = [e for e in raising if e.kind == "ai_inferred"]
    score += min(AI_CAP, 10 * len(opinions))
    strong = [e for e in solid if e.weight == "strong"]
    # Asking for money or secrets from a sender that is not what it seems.
    if "ai.sensitive_request" in evidence and any(e.section in ("sender", "links", "images") for e in strong):
        score += 15
    for key, floor in FLOORS.items():
        if key in evidence:
            score = max(score, floor)
    score = min(100, score)

    unchecked = [e.id for e in items if e.status == "unavailable"]
    damaged = "content.damaged" in evidence or any(
        e.id.endswith(".calendar") or e.id == "invite.time_conflict" for e in items)
    if score >= DANGEROUS and strong:
        label = "dangerous"
    elif score >= SUSPICIOUS:
        label = "suspicious"
    elif degraded or damaged:
        label = "needs_review"
    else:
        label = "no_threat_found"
    notable = raising + [e for e in items if e.id.endswith(".calendar")
                         or e.id in ("content.damaged", "invite.time_conflict")]
    notable.sort(key=lambda e: (e.kind == "ai_inferred", e.weight != "strong"))
    return Verdict(label, score, [e.id for e in notable], unchecked)


def reason_code(verdict: Verdict) -> str:
    ids = set(verdict.reasons)
    if "content.orders_ai_for_secrets" in ids:
        return "credential_theft"
    if ids & {"content.hidden_instructions", "content.attached_instructions", "image.attached_instructions"}:
        return "hidden_instructions"
    if any(i.startswith("file.") and not i.endswith(".calendar") for i in ids):
        return "malicious_file"
    if "ai.sensitive_request" in ids:
        return "credential_theft"
    if "content.pay_under_pressure" in ids:
        return "payment_fraud"
    if any(i.startswith(("url.", "qr.")) for i in ids):
        return "credential_theft"
    if any(i.startswith("sender.") for i in ids):
        return "impersonation"
    if "memory.known_bad" in ids:
        return "bad_reputation"
    return "other"


def plan_actions(verdict: Verdict, evidence: dict[str, Evidence], message_id: str,
                 sender_domain: str) -> list[tuple[str, dict]]:
    """The reversible steps to take now, and the irreversible one to ask a person about."""
    solid = [i for i in verdict.reasons if evidence[i].is_solid][:6]
    reason = reason_code(verdict)
    if verdict.label == "dangerous":
        actions = [
            ("quarantine_message", {"message_id": message_id, "reason": reason, "evidence_ids": solid}),
            ("label_message", {"message_id": message_id, "label": "dangerous"}),
            ("open_ticket", {"message_id": message_id, "reason": reason, "evidence_ids": solid}),
        ]
        fake = [i for i in solid if i == "sender.lookalike" and evidence[i].weight == "strong"]
        if fake and sender_domain:
            actions.append(("block_indicator", {"indicator": sender_domain, "evidence_ids": fake}))
        return actions
    if verdict.label == "suspicious":
        return [("label_message", {"message_id": message_id, "label": "suspicious"}),
                ("open_ticket", {"message_id": message_id, "reason": reason, "evidence_ids": solid})]
    if verdict.label == "needs_review":
        return [("label_message", {"message_id": message_id, "label": "needs-review"}),
                ("escalate", {"message_id": message_id, "reason": "could_not_check_everything"})]
    return [("label_message", {"message_id": message_id, "label": "checked"})]
