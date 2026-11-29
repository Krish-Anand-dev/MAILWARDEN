"""What a file really is, judged from its first bytes. Nothing is opened or run."""

from __future__ import annotations

import io
import zipfile

_MAGIC = (
    (b"MZ", "windows-program"), (b"\x7fELF", "linux-program"), (b"%PDF", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "png"), (b"\xff\xd8\xff", "jpeg"), (b"GIF87a", "gif"), (b"GIF89a", "gif"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole-document"), (b"Rar!\x1a\x07", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\x1f\x8b", "gzip"), (b"L\x00\x00\x00\x01\x14\x02\x00", "windows-shortcut"),
)
_OFFICE = (("word/", "docx"), ("xl/", "xlsx"), ("ppt/", "pptx"))


def detect(data: bytes) -> str:
    for magic, name in _MAGIC:
        if data.startswith(magic):
            return name
    if data.startswith(b"PK\x03\x04"):
        names = zip_names(data)
        for prefix, name in _OFFICE:
            if any(item.startswith(prefix) for item in names):
                return name
        return "zip"
    head = data[:2048].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith((b"<!doctype html", b"<html", b"<script")):
        return "html"
    if head.startswith(b"begin:vcalendar"):
        return "calendar"
    if not data:
        return "empty"
    return "binary" if b"\x00" in data[:4096] else "text"


def zip_names(data: bytes, limit: int = 200) -> list[str]:
    """Member names only; contents are not extracted."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return [info.filename for info in archive.infolist()[:limit]]
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        return []


def zip_is_encrypted(data: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return any(info.flag_bits & 0x1 for info in archive.infolist())
    except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
        return False
