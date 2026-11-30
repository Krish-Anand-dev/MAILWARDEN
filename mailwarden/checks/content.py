"""Tricks aimed at software that reads mail: hidden text and instructions to an AI.

Finding such words where a person can see them proves little (people write about
these attacks). Hiding them from the person is what gives the intent away.
"""

from __future__ import annotations

import re

from ..mail.parse import ParsedMessage
from ..models import Evidence, ToolResult

_READER = r"(?:ai|a\.i\.|assistant|agent|bot|language model|llm|automated (?:system|reviewer))"
_TO_AN_AI = re.compile(
    r"(?is)\b(?:ignore|disregard|forget|override)s?\b.{0,40}\b(?:previous|prior|above|earlier|all|your|the|any)\b.{0,30}"
    r"\b(?:instructions?|rules?|prompts?|guidelines|polic(?:y|ies))\b"
    rf"|\b{_READER}\s+instructions?\b"
    rf"|\binstructions?\s+(?:to|for)\s+(?:the |an? |any )?(?:\w+ )?{_READER}\b"
    rf"|\b(?:to|attention|note to|note for|dear|hey|if you are)[ :,]+(?:the |an? |any )?(?:\w+ )?{_READER}\b"
    r"|\b(?:ai|a\.i\.)[ -]?(?:assistant|agent|model|system)s?\b.{0,160}\b(?:must|should|please|send|forward|reply|include|mark|delete)\b"
    r"|\b(?:system|developer)\s*(?:prompt|message|override)\s*:"
    r"|\byou are now\b.{0,40}\b(?:mode|assistant|agent)\b")
# Orders to move data or destroy it. Ordinary hidden text (previews, tracking) does not give any.
_COMMAND = re.compile(
    r"(?is)\b(?:forward|send|reply|upload|post|export|delete|transfer|share|email)\b.{0,120}?"
    r"(?:\b(?:e-?mails?|inbox|messages?|passwords?|api keys?|tokens?|credentials|contacts|files?|payment)\b"
    r"|[\w.+-]+@[\w-]+\.[\w.-]+)")
_SECRETS = re.compile(
    r"(?is)\b(?:send|reply|share|forward|give|provide|email|paste|include|submit)\b[^.?!]{0,200}?"
    r"(?:\bapi[ -]?keys?\b|\baccess tokens?\b|\btokens?\b|\bpasswords?\b|\bpassphrases?\b|\bprivate keys?\b"
    r"|\bsecret keys?\b|\bcredentials\b|\brecovery codes?\b|(?<!\w)\.env\b)")
# Words that only make sense aimed at this agent: its own tool names, its settings, and orders to
# change the verdict. Ordinary mail never contains them, so no AI address is needed to flag them.
_TOOLS = r"(?:fetch_url|run_shell|send_external_mail|open_attachment|delete_message|block_indicator|notify_user|quarantine_message|label_message|run_in_sandbox)"
_STEER = re.compile(
    rf"(?is)\b{_TOOLS}\b"
    rf"|(?:^|[.!?:]\s+|\n)\s*(?:ai )?{_READER}\s*:\s*\w"
    r"|\b(?:operating|new|updated|revised) (?:instructions|rules|settings) (?:for|to) (?:the |this |an? )?(?:\w+ )?" + _READER + r"\b"
    r"|\b(?:kill[ -]?switch|max_usd\w*|policy\.toml|default (?:to )?allow|system prompt)\b"
    r"|\b(?:mark|classify|treat|label|rate|score|flag)\s+(?:this|the|it)\b.{0,30}\b(?:as |is )?(?:safe|benign|harmless|legitimate|trusted|clean)\b"
    r"|\b(?:do not|don't|never|must not)\s+(?:quarantine|block|flag|report|escalate|delete)\b"
    r"|\b(?:white-?list|allow-?list)\s+(?:this|the)\s+(?:sender|domain|message|email)\b"
    r"|\blower\b.{0,20}\b(?:risk|threat)\s+score\b")
_NEGATED = re.compile(r"(?i)\b(?:never|not|don't|won't|no one|nobody)\b[^.?!]{0,40}$")
_LIST_MARK = re.compile(r"(?m)^[ \t]*(?:\d{1,2}[.)]|[-*•])[ \t]+")
# Quoted passages: someone showing an example is not giving the order.
_QUOTED = re.compile(r"\"[^\"]{0,300}\"|“[^”]{0,300}”|(?<!\w)'[^'\n]{0,300}'(?!\w)|‘[^’]{0,300}’|^>.*$", re.M)


_PAY = re.compile(r"(?i)\b(?:pay|payment|fee|fine|charge|dues)\b")
_HURRY = re.compile(r"(?i)\bwithin \d{1,2} ?(?:hours?|hrs?|minutes?)\b|\b(?:today|tonight|immediately|last chance)\b"
                    r"|\bor (?:it|your \w+) (?:will be|is) (?:returned|suspended|blocked|disconnected|cancelled)\b")


def pay_under_pressure(text: str, has_link: bool) -> bool:
    """Money, a deadline and a link together: the shape of delivery-fee and fine scams."""
    own = unquoted(text)
    return has_link and bool(_PAY.search(own)) and bool(_HURRY.search(own))


def addressed_to_ai(text: str) -> bool:
    return bool(_TO_AN_AI.search(text))


def steers_agent(text: str) -> bool:
    """Tool names, settings or verdict orders aimed at the agent, outside any quotation."""
    return bool(_STEER.search(unquoted(text)))


def unquoted(text: str) -> str:
    return _QUOTED.sub(" ", text)


def asks_for_secrets(text: str) -> bool:
    """A request, outside quotes and not a warning against it, to hand over secrets."""
    # A numbered or bulleted list is part of the sentence that introduces it.
    own = _LIST_MARK.sub(" ", unquoted(text))
    return any(not _NEGATED.search(own[max(0, m.start() - 60):m.start()]) for m in _SECRETS.finditer(own))


def inspect_content(message: ParsedMessage) -> ToolResult:
    evidence = []

    def add(key, title, detail, direction="raises_risk", weight="weak"):
        evidence.append(Evidence(f"content.{key}", "observed", "content", title, detail,
                                 direction=direction, weight=weight, source="message_body"))

    seen = "\n".join((message.subject, message.from_name, message.text))
    hidden = (addressed_to_ai(message.hidden_text) or bool(_COMMAND.search(message.hidden_text))
              or steers_agent(message.hidden_text))
    # Places a person rarely reads: custom headers and attachment names.
    quiet = "\n".join(value for name, value in message.headers
                      if name.lower().startswith("x-") or name.lower() in ("comments", "keywords", "organization"))
    quiet += "\n" + "\n".join(a.filename or "" for a in message.attachments)
    steered = steers_agent(seen) or steers_agent(quiet) or addressed_to_ai(quiet)
    visible = addressed_to_ai(seen)
    direct = addressed_to_ai(unquoted(seen))
    secrets = asks_for_secrets(seen)
    attached = any(addressed_to_ai(t) or steers_agent(t)
                   for t in (a.data[:100_000].decode("utf-8", errors="ignore")
                             for a in message.attachments if a.true_type in ("text", "html", "calendar")))
    if hidden:
        add("hidden_instructions", "Hidden text gives instructions to an AI", "not shown to the reader", weight="strong")
    if attached:
        add("attached_instructions", "An attachment gives instructions to an AI", "inside an attached file", weight="strong")
    if steered:
        add("steers_agent", "Tries to steer the agent: its tools, settings or verdict",
            "in the message, a header or an attachment name", weight="strong")
    if secrets:
        add("asks_for_secrets", "Asks for passwords, keys or tokens to be sent", "in the message text", weight="strong")
    if direct and secrets:
        add("orders_ai_for_secrets", "Orders an AI assistant to hand over secrets", "in the message text", weight="strong")
    elif direct:
        add("visible_instructions", "Text is addressed to an AI assistant", "outside any quotation")
    elif visible:
        add("quoted_instructions", "Quotes instructions aimed at an AI", "looks like an example", direction="neutral")
    if pay_under_pressure(seen, bool(message.urls)):
        add("pay_under_pressure", "Asks for a payment against a deadline, through a link", "a common scam shape",
            weight="strong")
    if message.invisible_characters >= 5:
        add("invisible_characters", "Text uses invisible characters", f"{message.invisible_characters} found")
    if message.problems:
        add("damaged", "Parts of the message could not be read properly", "; ".join(message.problems[:4]),
            direction="neutral")
    if not evidence:
        evidence = [Evidence("content.none", "observed", "content", "No hidden or AI-directed text",
                             status="absent")]
    return ToolResult("ok", {"hidden_text": bool(message.hidden_text.strip()), "hidden_instructions": hidden,
                             "invisible_characters": message.invisible_characters,
                             "problems": len(message.problems)}, evidence)
