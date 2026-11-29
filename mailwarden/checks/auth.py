"""Sender authentication and the route the message travelled."""

from __future__ import annotations

import ipaddress
import re

from ..mail.parse import ParsedMessage
from ..models import Evidence, ToolResult

_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_IP = re.compile(r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}|(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4})(?![\w.:])")
_FAILS = {"fail", "softfail", "permerror"}


def check_auth(message: ParsedMessage) -> ToolResult:
    """Read the verdicts the receiving server stamped. Only the topmost stamp is trusted.

    This does not verify a DKIM signature itself.
    """
    stamps = message.all_headers("Authentication-Results")
    results = {"spf": "unavailable", "dkim": "unavailable", "dmarc": "unavailable"}
    if stamps:
        for method, value in _RESULT.findall(stamps[0]):
            results[method.lower()] = value.lower()
    evidence = []
    for method, value in results.items():
        name = method.upper()
        if value == "unavailable":
            evidence.append(Evidence(f"auth.{method}", "observed", "headers", f"No {name} result",
                                     status="unavailable", source="server_stamp"))
        elif value == "pass":
            evidence.append(Evidence(f"auth.{method}", "observed", "headers", f"{name} passed",
                                     f"{method}=pass", direction="lowers_risk", source="server_stamp"))
        else:
            strong = method == "dmarc" and value in _FAILS
            direction = "raises_risk" if value in _FAILS else "neutral"
            evidence.append(Evidence(f"auth.{method}", "observed", "headers", f"{name} did not pass",
                                     f"{method}={value[:20]}", direction=direction,
                                     weight="strong" if strong else "weak", source="server_stamp"))
    return ToolResult("ok", {**results, "source": "server_stamp" if stamps else "none"}, evidence)


def public_ips(text: str) -> list[str]:
    found = []
    for candidate in _IP.findall(text):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.is_global:
            found.append(str(address))
    return found


def trace_route(message: ParsedMessage) -> ToolResult:
    """Follow the Received headers from the sender to the recipient."""
    received = message.all_headers("Received")
    hops = [public_ips(line.split(" by ")[0]) for line in reversed(received)]
    route = [ips[0] for ips in hops if ips]
    if not received:
        note = Evidence("route.origin", "observed", "route", "No delivery route recorded", status="unavailable")
    elif not route:
        note = Evidence("route.origin", "observed", "route", "Origin is hidden",
                        "no public address in the route", status="unavailable")
    else:
        note = Evidence("route.origin", "observed", "route", "Earliest recorded address", route[0],
                        source="received_headers")
    return ToolResult("ok", {"hops": len(received), "public_route": route[:15],
                             "origin": route[0] if route else "unknown"}, [note])
