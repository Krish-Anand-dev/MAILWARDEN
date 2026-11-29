"""One action that halts everything.

The switch is a file, so a second terminal, the monitor or Ctrl+C can all stop a
running agent. It stays on until a person turns it off with an explicit command.
"""

from __future__ import annotations

import json
import signal
from datetime import datetime, timezone
from pathlib import Path

HALT_FILE = "HALT"


class KillSwitch:
    def __init__(self, state_dir: Path | str) -> None:
        self.path = Path(state_dir) / HALT_FILE

    def engage(self, by: str, reason: str = "") -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        note = {"by": by, "reason": reason, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        self.path.write_text(json.dumps(note), encoding="utf-8")

    def engaged(self) -> bool:
        # If the flag cannot be checked, stop: unknown is not "safe to continue".
        try:
            self.path.stat()
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return True

    def details(self) -> dict[str, str]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def release(self) -> None:
        self.path.unlink(missing_ok=True)

    def install_sigint(self) -> None:
        """Make Ctrl+C engage the switch, so it is logged like any other stop."""
        signal.signal(signal.SIGINT, lambda *_: self.engage("sigint", "Ctrl+C"))
