"""How a tool declares itself. What it is allowed to do is decided by the policy, not here."""

from __future__ import annotations

import inspect
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from .models import ToolResult

Handler = Callable[[dict[str, Any]], "ToolResult | Awaitable[ToolResult]"]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    handler: Handler
    params: dict[str, type] = field(default_factory=dict)  # every one is required
    changes_state: bool = False

    def __post_init__(self) -> None:
        # A plain function runs in a thread, which cannot be stopped part way. Anything
        # that changes state must be async so the kill switch can cancel it, and must make
        # its change in one step after its last await, so a cancel leaves nothing half done.
        if self.changes_state and not inspect.iscoroutinefunction(self.handler):
            raise ValueError(f"{self.name} changes state, so its handler must be async")

    def argument_problem(self, args: dict[str, Any]) -> str:
        missing = sorted(set(self.params) - set(args))
        extra = sorted(set(args) - set(self.params))
        if missing:
            return f"missing argument: {', '.join(missing)}"
        if extra:
            return f"unexpected argument: {', '.join(extra)}"
        for name, kind in self.params.items():
            value = args[name]
            if not isinstance(value, kind) or (kind is not bool and isinstance(value, bool)):
                return f"argument {name} must be {kind.__name__}"
        return ""


class ToolRegistry:
    def __init__(self, specs: list[ToolSpec] | None = None) -> None:
        self._specs: dict[str, ToolSpec] = {}
        for spec in specs or []:
            self.add(spec)

    def add(self, spec: ToolSpec) -> None:
        if spec.name in self._specs:
            raise ValueError(f"tool {spec.name} is already registered")
        self._specs[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def names(self) -> list[str]:
        return sorted(self._specs)
