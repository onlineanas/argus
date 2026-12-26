"""The one interface every phase implements."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from typing import ClassVar, TypeVar

from .. import proc
from ..model import PhaseResult, RunConfig, Target, ToolError, ToolTimeout

T = TypeVar("T")
FIRST_SHARE = 0.6  # of the time left, for each attempt that still has another one behind it
ENOUGH = 5  # seconds below which another attempt is pointless


class Tool:
    id: ClassVar[str] = ""
    name: ClassVar[str] = ""
    platforms: ClassVar[tuple[str, ...]] = ("android",)
    kind: ClassVar[str] = "static"  # "static" or "dynamic"
    tier: ClassVar[str] = "static"  # builtin, static, mobsf, network, dynamic, advanced
    license: ClassVar[str] = ""
    commercial: ClassVar[bool] = False
    url: ClassVar[str] = ""
    summary: ClassVar[str] = ""
    timeout: ClassVar[int] = 300
    binaries: ClassVar[tuple[str, ...]] = ()  # any one of these is enough
    version_args: ClassVar[tuple[str, ...]] = ("--version",)
    latest: ClassVar[str] = ""  # "pypi:name" or "github:owner/repo"
    network: ClassVar[bool] = False  # talks to an outside service
    api_key: ClassVar[str] = ""  # name of the key it cannot run without
    opt_in: ClassVar[bool] = False
    needs: ClassVar[tuple[str, ...]] = ()  # phases whose output it reads; `use` in the console runs them first
    hint: ClassVar[str] = ""

    def __init__(self) -> None:
        self.attempts: list[str] = []
        self.on_step: Callable[[str], None] = lambda _text: None

    def step(self, text: str) -> None:
        """Tell whoever watches the scan what this phase is doing."""
        self.on_step(text)

    def first_working(self, timeout: float, ways: Sequence[tuple[str, Callable[[float], T]]]) -> T:
        """Try each way in turn within one time limit, and keep a record of what went wrong."""
        clock = proc.Deadline(timeout)
        for number, (label, way) in enumerate(ways):
            last = number == len(ways) - 1
            left = clock.left
            if number:
                self.step(f"trying again: {label}")
            try:
                value = way(left if last else left * FIRST_SHARE)
            except (ToolError, ToolTimeout) as exc:
                self.attempts.append(f"{label}: {exc}"[:400])
                if last or clock.remaining < ENOUGH:
                    raise
                continue
            if number:
                self.attempts.append(f"{label}: worked")
            return value
        raise ToolError("there was nothing to try")

    def binary(self) -> str | None:
        return proc.which(*self.binaries)

    def is_installed(self) -> bool:
        return not self.binaries or self.binary() is not None

    def install_hint(self) -> str:
        return self.hint or f"argus install {self.id}"

    def version(self) -> str | None:
        path = self.binary() if self.binaries else None
        if not path:
            return None
        if known := proc.installed_version(self.id):
            return known
        text = proc.quick([path, *self.version_args])
        if "Traceback (most recent call last)" in text:
            return None  # the numbers in a crash are not a version
        lines = [ln for ln in text.splitlines() if "JAVA" not in ln]
        match = re.search(r"\d+(?:\.\d+)+", "\n".join(lines))
        return match.group(0) if match else None

    def uses_network(self, config: RunConfig) -> bool:
        return self.network

    def precheck(self, target: Target, config: RunConfig) -> None:
        """Raise PhaseSkipped when the target gives this tool nothing to work on."""

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        raise NotImplementedError

    def result(self, **kwargs) -> PhaseResult:
        return PhaseResult(id=self.id, name=self.name, **kwargs)
