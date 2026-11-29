"""The two memory tools: compare a message with the past, and record what was learned."""

from __future__ import annotations

from urllib.parse import urlsplit

from ..checks.iocs import indicators
from ..checks.urls import analyse
from ..mail.parse import ParsedMessage
from ..memory import Memory, normalise
from ..models import Evidence, ToolResult
from ..text import domain_of, safe_token
from ..tools import ToolSpec

_BAD_LINK = {"mismatch", "lookalike", "credentials", "ip_host", "form"}


def message_indicators(message: ParsedMessage) -> list[tuple[str, str]]:
    found = indicators(message)
    pairs = [normalise(kind, value) for kind, key in (("domain", "domains"), ("ip", "ips"), ("url", "urls"),
                                                      ("sha256", "hashes")) for value in found[key]]
    # The recipient's own domain says nothing about an attacker.
    own = {domain_of(address) for address in message.recipients}
    return list(dict.fromkeys(pair for pair in pairs if pair and pair[1] not in own))


def proven_bad(message: ParsedMessage, evidence: dict[str, Evidence]) -> list[tuple[str, str]]:
    """Only what solid evidence ties to the attack: not every address in a bad message."""
    chosen = []
    lookalike = evidence.get("sender.lookalike")
    if lookalike and lookalike.weight == "strong":
        chosen.append(normalise("domain", domain_of(message.from_address)))
    for url in message.urls:
        host, findings = analyse(url)
        if host and _BAD_LINK & set(findings):
            chosen.append(normalise("url", url.address))
    for item in message.attachments:
        if any(e.id.startswith(f"file.{item.id}.") and e.weight == "strong" and e.direction == "raises_risk"
               for e in evidence.values()):
            chosen.append(("sha256", item.sha256))
    # The recipient's own domain is never listed.
    own = {domain_of(address) for address in message.recipients}
    return list(dict.fromkeys(pair for pair in chosen if pair and pair[1] not in own))


def memory_tools(memory: Memory, message: ParsedMessage, learned: dict) -> list[ToolSpec]:
    def correlate_campaign(args):
        if args["message_id"] != message.id:
            return ToolResult("error", {"reason": "there is no such message"})
        match = memory.lookup(message_indicators(message), message.id)
        evidence = []
        if match["bad"]:
            kind, value, source = match["bad"][0]
            evidence.append(Evidence("memory.known_bad", "reputation", "memory", "Carries a known bad indicator",
                                     f"{kind} {safe_token(value, 70)} from {safe_token(source, 60)}"
                                     f" ({len(match['bad'])} match(es))",
                                     direction="raises_risk", weight="strong", source=source))
        if match["seen"]:
            kind, value, count = max(match["seen"], key=lambda item: item[2])
            evidence.append(Evidence("memory.seen_before", "observed", "memory", "Shares indicators with earlier mail",
                                     f"{kind} {safe_token(value, 70)} in {count} other message(s)", source="memory"))
        if not evidence:
            evidence = [Evidence("memory.none", "observed", "memory", "Nothing matches past mail or feeds",
                                 status="absent", source="memory")]
        return ToolResult("ok", {"known_bad": len(match["bad"]), "seen_before": len(match["seen"])}, evidence)

    async def update_memory(args):
        if args["message_id"] != message.id or "verdict" not in learned:
            return ToolResult("error", {"reason": "there is nothing to record"})
        memory.remember(message.id, learned["verdict"], learned["indicators"], learned["bad"])
        return ToolResult("ok", {"remembered": len(learned["indicators"]), "marked_bad": len(learned["bad"]),
                                 "verdict": learned["verdict"]})

    return [
        ToolSpec("correlate_campaign", correlate_campaign, {"message_id": str}),
        ToolSpec("update_memory", update_memory, {"message_id": str, "run_id": str, "evidence_ids": list},
                 changes_state=True),
    ]
