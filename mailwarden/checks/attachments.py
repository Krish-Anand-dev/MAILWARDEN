"""Static look at attached files. Nothing is opened, extracted to disk or run."""

from __future__ import annotations

import re
from datetime import datetime

from ..mail.filetype import zip_is_encrypted, zip_names
from ..mail.parse import Attachment, ParsedMessage
from ..models import Evidence, ToolResult
from ..text import INVISIBLE, safe_token

PER_MESSAGE = 10
RUNNABLE = {"exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi",
            "jar", "lnk", "iso", "img", "reg", "apk", "dll"}
_LOOKS_HARMLESS = {"pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "jpeg", "png", "csv", "ppt", "pptx"}
_EXPECTED = {"pdf": "pdf", "png": "png", "jpg": "jpeg", "jpeg": "jpeg", "gif": "gif", "docx": "docx",
             "xlsx": "xlsx", "pptx": "pptx", "zip": "zip"}


def _extensions(name: str) -> list[str]:
    return [part.strip().lower() for part in name.split(".")[1:]]


def calendar_problems(data: bytes) -> list[str]:
    """Dates in a calendar file that cannot be right."""
    text = re.sub(r"\r?\n[ \t]", "", data.decode("utf-8", errors="replace"))
    problems = []
    for block in re.findall(r"BEGIN:VEVENT(.*?)END:VEVENT", text, re.S) or []:
        times, written = {}, {}
        # The text as written, so clock times can be compared even when the date itself is impossible.
        for key, zone, day, clock in re.findall(r"^(DTSTART|DTEND)([^:\r\n]*):(\d{8})T(\d{6})", block, re.M):
            written[key] = (zone, day, clock)
        if len(written) == 2:
            start, end = written["DTSTART"], written["DTEND"]
            if start[:2] == end[:2] and end[2] < start[2]:
                problems.append("ends before it starts")
        for key, value in re.findall(r"^(DTSTART|DTEND)[^:\r\n]*:(\S+)", block, re.M):
            try:
                times[key] = datetime.strptime(value.rstrip("Z")[:15], "%Y%m%dT%H%M%S" if "T" in value else "%Y%m%d")
            except ValueError:
                problems.append("impossible date")
        if "DTSTART" in times and "DTEND" in times and times["DTEND"] < times["DTSTART"]:
            problems.append("ends before it starts")
        if not re.search(r"^DTSTART", block, re.M):
            problems.append("no start time")
    if "BEGIN:VEVENT" in text and "END:VEVENT" not in text:
        problems.append("cut off")
    return sorted(set(problems))


def analyse_one(item: Attachment) -> list[tuple[str, str, str]]:
    """(finding, title, weight) for one file."""
    found = []
    name = INVISIBLE.sub("", item.filename)
    ext = _extensions(name)
    last = ext[-1] if ext else ""
    if name != item.filename:
        found.append(("hidden_chars", "File name hides characters that change how it reads", "strong"))
    if item.true_type in ("windows-program", "linux-program", "windows-shortcut"):
        found.append(("program", "Attachment is a program", "strong"))
    elif last in RUNNABLE:
        found.append(("runnable", "Attachment can run code when opened", "strong"))
    if len(ext) >= 2 and last in RUNNABLE and ext[-2] in _LOOKS_HARMLESS:
        found.append(("double_extension", "File name pretends to be a document", "strong"))
    if last in _EXPECTED and item.true_type not in (_EXPECTED[last], "empty"):
        found.append(("type_mismatch", "File content does not match its name", "strong"))
    if item.true_type in ("zip", "docx", "xlsx", "pptx"):
        members = zip_names(item.data)
        if any(member.lower().endswith("vbaproject.bin") for member in members):
            found.append(("macros", "Document contains macros", "strong"))
        if item.true_type == "zip" and any((_extensions(m) or [""])[-1] in RUNNABLE for m in members):
            found.append(("archive_runnable", "Archive contains a file that can run", "strong"))
        if zip_is_encrypted(item.data):
            found.append(("encrypted", "Password-protected archive cannot be inspected", "weak"))
    if item.true_type == "ole-document" and b"V\x00B\x00A\x00" in item.data:
        found.append(("macros", "Document contains macros", "strong"))
    if item.true_type == "html" or last in ("html", "htm", "svg"):
        found.append(("web_page", "Attachment is a web page that opens in the browser", "weak"))
    if item.true_type == "pdf" and re.search(rb"/(?:JavaScript|JS|Launch)\b", item.data):
        found.append(("pdf_active", "PDF contains active content", "strong"))
    return found


def analyze_attachments(message: ParsedMessage) -> ToolResult:
    evidence, files = [], []
    for item in message.attachments[:PER_MESSAGE]:
        findings = analyse_one(item)
        label = f"{safe_token(item.filename, 60)} ({item.true_type})"
        for finding, title, weight in findings:
            evidence.append(Evidence(f"file.{item.id}.{finding}", "observed", "attachments", title, label,
                                     direction="raises_risk", weight=weight, source="static_analysis"))
        broken = []
        if item.true_type == "calendar" or item.filename.lower().endswith(".ics"):
            broken = calendar_problems(item.data)
            if broken:
                evidence.append(Evidence(f"file.{item.id}.calendar", "observed", "attachments",
                                         "Calendar invite has invalid details", ", ".join(broken),
                                         source="static_analysis"))
        files.append({"id": item.id, "type": item.true_type, "size": item.size, "sha256": item.sha256,
                      "findings": [finding for finding, _, _ in findings], "calendar_problems": broken})
    skipped = len(message.attachments) - len(files)
    if skipped > 0:
        evidence.append(Evidence("file.skipped", "observed", "attachments", "Some attachments were not checked",
                                 f"{skipped} over the limit", status="unavailable"))
    if not evidence:
        title = "No risky attachment patterns" if files else "No attachments"
        evidence = [Evidence("file.none", "observed", "attachments", title, status="absent")]
    return ToolResult("ok", {"files": files, "skipped": max(skipped, 0)}, evidence)
