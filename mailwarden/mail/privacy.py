"""Mask personal numbers and secrets before any text leaves this machine."""

from __future__ import annotations

import re

_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_RULES = (
    ("secret", re.compile(r"(?i)\b(?:api[_ -]?key|secret|token|password|passwd|passphrase)\b\s*(?:is|[:=])\s*\S+")),
    ("secret", re.compile(r"\b(?:sk|pk|ghp|gho|xox[bap])[-_][A-Za-z0-9_-]{12,}|\bAKIA[0-9A-Z]{16}\b")),
    ("pan", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("ssn", re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")),
    ("aadhaar", re.compile(r"(?<!\d)[2-9]\d{3}[ -]\d{4}[ -]\d{4}(?!\d)")),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("phone", re.compile(r"(?<![\w/.])(?:\+\d{1,3}[ -]?)?(?:\(\d{2,5}\)[ -]?)?\d{3,5}[ -]?\d{5,6}(?![\w/])")),
)


def _luhn(digits: str) -> bool:
    total = 0
    for index, digit in enumerate(reversed(digits)):
        value = int(digit) * (2 if index % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


def mask(text: str) -> tuple[str, dict[str, int]]:
    """Return the masked text and how many of each kind were removed."""
    counts: dict[str, int] = {}

    def hide(kind: str) -> str:
        counts[kind] = counts.get(kind, 0) + 1
        return f"[{kind} removed]"

    def card(match: re.Match) -> str:
        digits = re.sub(r"\D", "", match.group())
        return hide("card") if _luhn(digits) else match.group()

    text = _CARD.sub(card, text)
    for kind, pattern in _RULES:
        text = pattern.sub(lambda _match, kind=kind: hide(kind), text)
    return text, counts
