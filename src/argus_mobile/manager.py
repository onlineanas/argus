"""Decide which phases run, enforce their time limits and keep them away from each other."""

from __future__ import annotations

import json
import os
import signal
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterable, Iterator

from . import proc
from .model import PhaseResult, PhaseSkipped, RunConfig, Skip, Status, Target, ToolTimeout
from .redact import scrub
from .tools.base import Tool

BACKSTOP_GRACE = 10


class BackstopTimeout(BaseException):
    """Raised by SIGALRM. A BaseException so that a tool's ``except Exception`` cannot swallow it."""


class AuthorizationRequired(Exception):
    pass


@contextmanager
def backstop(seconds: float) -> Iterator[None]:
    """Second, independent limit for tools that ignore the timeout they were given."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def fire(_signum, _frame):
        raise BackstopTimeout()

    previous = signal.signal(signal.SIGALRM, fire)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def write_atomic(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


class PhaseManager:
    def __init__(
        self,
        tools: Iterable[Tool],
        target: Target,
        config: RunConfig,
        on_event: Callable[[str, Tool, PhaseResult | None], None] | None = None,
        grace: float = BACKSTOP_GRACE,
    ):
        self.tools = list(tools)
        self.target, self.config, self.grace = target, config, grace
        self.on_event = on_event or (lambda *_: None)
        self.done: dict[str, PhaseResult] = {}
        self.interrupted = False

    # -- which phases run -------------------------------------------------------------------------

    def gate(self, tool: Tool) -> PhaseResult | None:
        """Return the finished result of a phase that must not start, or None if it may."""

        def skip(code: Skip, reason: str, status: Status = Status.SKIPPED) -> PhaseResult:
            return PhaseResult(tool.id, tool.name, status, reason=reason, code=code.value)

        cfg = self.config
        if tool.id in cfg.disabled:
            return skip(Skip.USER, "turned off by the user", Status.DISABLED)
        if cfg.only and tool.id not in cfg.only:
            return skip(Skip.USER, "not in the list given to --only", Status.DISABLED)
        if self.target.platform not in tool.platforms:
            return skip(
                Skip.PLATFORM,
                f"supports {' and '.join(tool.platforms)}; the target is {self.target.platform}",
            )
        if tool.opt_in and tool.id not in cfg.enabled | cfg.only:
            return skip(Skip.NOT_OPTED_IN, f"advanced phase, off by default; turn it on with --enable {tool.id}")
        if tool.kind == "dynamic" and not cfg.dynamic:
            return skip(Skip.NO_DEVICE, "dynamic analysis was not enabled for this run")
        if tool.kind == "dynamic" and not cfg.device:
            return skip(
                Skip.NO_DEVICE,
                cfg.options.get("device_error") or "no rooted, emulated or jailbroken device was confirmed",
            )
        if tool.uses_network(cfg) and cfg.offline:
            return skip(Skip.OFFLINE, "sends data to an outside service and this run is offline")
        if tool.api_key and not cfg.api_keys.get(tool.api_key):
            return skip(Skip.NO_API_KEY, f"no API key configured for {tool.api_key}")
        if not tool.is_installed():
            missing = " or ".join(tool.binaries) or tool.name
            return skip(Skip.TOOL_MISSING, f"{missing} is not installed; install it with: {tool.install_hint()}")
        try:
            tool.precheck(self.target, cfg)
        except PhaseSkipped as exc:
            return skip(exc.code, exc.reason)
        return None

    # -- running them -----------------------------------------------------------------------------

    def run_phase(self, tool: Tool) -> PhaseResult:
        limit = self.config.timeout_for(tool.id, tool.timeout)
        start = time.monotonic()

        def ended(status: Status, reason: str, code: str | None = None) -> PhaseResult:
            return PhaseResult(tool.id, tool.name, status, reason=reason, code=code)

        try:
            with backstop(limit + self.grace):
                result = self.gate(tool)
                if result is None:
                    self.on_event("start", tool, None)
                    start = time.monotonic()
                    result = tool.run(self.target, self.config, limit)
                    result.id, result.name = tool.id, tool.name
        except PhaseSkipped as exc:
            result = ended(Status.SKIPPED, exc.reason, exc.code.value)
        except (ToolTimeout, BackstopTimeout):
            result = ended(Status.TIMEOUT, f"stopped after {time.monotonic() - start:.0f}s (limit {limit}s)")
        except Exception as exc:  # one phase must never take the run down
            result = ended(Status.FAILED, f"{type(exc).__name__}: {exc}"[:600])
        finally:
            proc.kill_active()
        if result.status in (Status.SKIPPED, Status.DISABLED):
            result.duration_s = 0.0
        else:
            result.duration_s = round(time.monotonic() - start, 1)
        for finding in result.findings:
            finding.tool = finding.tool or tool.id
        return scrub(result, self.config)

    def run(self) -> list[PhaseResult]:
        if not self.config.authorized:
            raise AuthorizationRequired("authorization to test this application was not confirmed")
        for tool in self.tools:
            if tool.id in self.done:
                self.config.artifacts.update(self.done[tool.id].artifacts)
                continue
            if self.interrupted:
                break
            try:
                result = self.run_phase(tool)
            except KeyboardInterrupt:
                proc.kill_active()
                self.interrupted = True
                break
            self.config.artifacts.update(result.artifacts)
            self.done[tool.id] = result
            self.save()
            self.on_event("end", tool, result)
        return self.results()

    def results(self) -> list[PhaseResult]:
        """One entry for every phase, including those an interrupted run never reached."""
        return [
            self.done.get(t.id)
            or PhaseResult(
                t.id, t.name, Status.SKIPPED, reason="the run was interrupted; continue it with --resume",
                code=Skip.INTERRUPTED.value,
            )
            for t in self.tools
        ]

    # -- resuming ---------------------------------------------------------------------------------

    @property
    def state_file(self) -> Path:
        return self.config.run_dir / "state.json"

    def save(self) -> None:
        state = {"sha256": self.target.sha256, "phases": [r.to_dict() for r in self.done.values()]}
        write_atomic(self.state_file, json.dumps(state, indent=1))

    def load(self) -> int:
        state = json.loads(self.state_file.read_text(encoding="utf-8"))
        if state["sha256"] != self.target.sha256:
            raise ValueError("this results folder belongs to a different file")
        known = {t.id for t in self.tools}
        self.done = {p["id"]: PhaseResult.from_dict(p) for p in state["phases"] if p["id"] in known}
        return len(self.done)
