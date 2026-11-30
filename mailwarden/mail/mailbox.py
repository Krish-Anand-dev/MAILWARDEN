"""A mailbox made of folders, so anyone can run and inspect it without a mail account.

    <root>/inbox        drop .eml files here; .txt files are forwarded text messages
    <root>/quarantine   moved here by the agent, and can be moved back
    <root>/labels.json  labels the agent added

Message files are only ever found by id. No path from a message or from the
planner is used to open, move or delete anything.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from .parse import MAX_BYTES

FOLDERS = ("inbox", "quarantine")
SUFFIXES = (".eml", ".txt")
SETTLE_S = 0.5  # a file this fresh may still be being written


class MailboxError(RuntimeError):
    pass


def message_id(raw: bytes) -> str:
    return f"m_{hashlib.sha256(raw).hexdigest()[:16]}"


class Mailbox:
    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)
        for folder in FOLDERS:
            (self.root / folder).mkdir(parents=True, exist_ok=True)
        self._known: dict[Path, tuple[int, int, str]] = {}  # path -> (size, mtime, id)

    def _files(self, folder: str) -> list[Path]:
        directory = self.root / folder
        if not directory.is_dir():
            raise MailboxError(f"the {folder} folder is not there")
        # Links are skipped, so a message cannot point the agent at another file.
        return sorted(p for p in directory.iterdir()
                      if p.suffix.lower() in SUFFIXES and p.is_file() and not p.is_symlink())

    def _id(self, path: Path) -> str | None:
        try:
            info = path.stat()
            cached = self._known.get(path)
            if cached and cached[:2] == (info.st_size, info.st_mtime_ns):
                return cached[2]
            with path.open("rb") as handle:
                found = message_id(handle.read(MAX_BYTES + 1))
        except OSError:
            return None
        self._known[path] = (info.st_size, info.st_mtime_ns, found)
        return found

    def list(self, folder: str = "inbox", settle_s: float = 0.0) -> list[str]:
        """Ids of the messages in a folder; identical copies count once."""
        ready = []
        for path in self._files(folder):
            try:
                if settle_s and time.time() - path.stat().st_mtime < settle_s:
                    continue
            except OSError:
                continue
            found = self._id(path)
            if found:
                ready.append(found)
        return list(dict.fromkeys(ready))

    def find(self, wanted: str, folders: tuple[str, ...] = FOLDERS) -> tuple[str, Path] | None:
        for folder in folders:
            for path in self._files(folder):
                if self._id(path) == wanted:
                    return folder, path
        return None

    def read(self, wanted: str) -> bytes:
        found = self.find(wanted)
        if not found:
            raise MailboxError("there is no such message")
        with found[1].open("rb") as handle:
            return handle.read(MAX_BYTES + 1)

    def is_forwarded(self, wanted: str) -> bool:
        found = self.find(wanted)
        return bool(found) and found[1].suffix.lower() == ".txt"

    def move(self, wanted: str, source: str, target: str) -> int:
        """Move every copy of a message. Returns how many moved; never overwrites a file."""
        moved = 0
        for path in self._files(source):
            if self._id(path) != wanted:
                continue
            destination = self.root / target / path.name
            number = 1
            while destination.exists():
                destination = self.root / target / f"{path.stem}-{number}{path.suffix}"
                number += 1
            os.replace(path, destination)
            moved += 1
        return moved

    def delete(self, wanted: str) -> int:
        """Remove a message for good."""
        removed = 0
        for folder in FOLDERS:
            for path in self._files(folder):
                if self._id(path) == wanted:
                    path.unlink()
                    removed += 1
        return removed

    # Labels
    @property
    def _labels_path(self) -> Path:
        return self.root / "labels.json"

    def labels(self) -> dict[str, list[str]]:
        try:
            return json.loads(self._labels_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as error:
            raise MailboxError("the labels file cannot be read") from error

    def set_label(self, wanted: str, label: str, present: bool = True) -> bool:
        """Add or remove a label. Returns False if nothing changed."""
        labels = self.labels()
        current = set(labels.get(wanted, []))
        if (label in current) == present:
            return False
        current.symmetric_difference_update({label})
        labels[wanted] = sorted(current)
        if not labels[wanted]:
            del labels[wanted]
        temporary = self._labels_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(labels, indent=1), encoding="utf-8")
        os.replace(temporary, self._labels_path)
        return True
