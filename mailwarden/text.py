"""Helpers for strings that came from someone else."""

from __future__ import annotations

import re

# Zero-width characters and direction overrides: invisible, and used to hide or disguise text.
INVISIBLE = re.compile("[​-‏ -‮⁠-⁤⁦-⁩﻿­]")
_UNSAFE = re.compile(r"[^A-Za-z0-9._@:/+\-\[\]]")
_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "ac", "edu"}


def safe_token(value: str, limit: int = 80) -> str:
    """A name, domain or filename cut down so it cannot carry sentences or control codes."""
    return _UNSAFE.sub("_", value or "")[:limit]


def strip_invisible(value: str) -> str:
    return INVISIBLE.sub("", value)


def domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip().strip(">").lower().rstrip(".") if "@" in address else ""


def registrable_domain(host: str) -> str:
    """`mail.shop.example.co.uk` -> `example.co.uk`. A heuristic, not the full suffix list."""
    labels = [part for part in host.lower().rstrip(".").split(".") if part]
    if len(labels) <= 2:
        return ".".join(labels)
    take = 3 if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL else 2
    return ".".join(labels[-take:])
