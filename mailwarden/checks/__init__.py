"""Read-only checks the planner can choose. They work offline and open nothing.

Each takes a message id and returns evidence. Text written by the sender is never
returned: only cut-down names, domains and counts.
"""

from __future__ import annotations

from ..mail.parse import ParsedMessage
from ..models import ToolResult
from ..tools import ToolSpec
from .attachments import analyze_attachments
from .auth import check_auth, trace_route
from .content import inspect_content
from .images import decode_qr
from .iocs import extract_iocs
from .sender import inspect_sender
from .urls import inspect_urls

CHECKS = {
    "check_auth": check_auth,
    "trace_route": trace_route,
    "inspect_sender": inspect_sender,
    "inspect_urls": inspect_urls,
    "inspect_content": inspect_content,
    "analyze_attachment": analyze_attachments,
    "decode_qr": decode_qr,
    "extract_iocs": extract_iocs,
}


def check_tools(messages: dict[str, ParsedMessage]) -> list[ToolSpec]:
    """Wrap each check as a tool over the messages parsed in this run."""
    def make(name, function):
        def handler(args):
            message = messages.get(args["message_id"])
            if message is None:
                return ToolResult("error", {"reason": "there is no such message"})
            return function(message)
        return ToolSpec(name, handler, {"message_id": str})
    return [make(name, function) for name, function in CHECKS.items()]
