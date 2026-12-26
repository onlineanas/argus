"""Run child processes so that nothing outlives its time limit."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .hints import REPAIR, with_advice
from .model import ToolError, ToolTimeout

_active: set[subprocess.Popen] = set()


def tools_home() -> Path:
    base = os.environ.get("ARGUS_HOME")
    return Path(base) if base else Path.home() / ".local" / "share" / "argus"


def activate_tools_path() -> None:
    """Put the tools Argus installed ahead of the rest of PATH."""
    bin_dir = str(tools_home() / "bin")
    parts = os.environ.get("PATH", "").split(os.pathsep)
    if bin_dir not in parts:
        os.environ["PATH"] = os.pathsep.join([bin_dir, *parts])


def which(*names: str) -> str | None:
    return next((found for name in names if (found := shutil.which(name))), None)


def _kill(proc: subprocess.Popen) -> None:
    for sig, grace in ((signal.SIGTERM, 2), (signal.SIGKILL, 5)):
        try:
            os.killpg(proc.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(grace)
        except subprocess.TimeoutExpired:
            continue
        if sig is signal.SIGTERM:
            # The leader is gone; make sure children that ignored SIGTERM are too.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        return


def kill_active() -> None:
    for proc in list(_active):
        _kill(proc)
        _active.discard(proc)


def run(
    argv: list[str],
    timeout: float,
    log: Path | None = None,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    ok: tuple[int, ...] | None = (0,),
    ends_by_timeout: bool = False,
) -> str:
    """Run argv in its own process group and return its combined output.

    The whole group is killed when time is up, so wrapper scripts cannot leave a JVM behind.
    ``ends_by_timeout`` is for capture tools that are meant to be stopped by the clock.
    """
    log = log or Path(os.devnull)
    if log != Path(os.devnull):
        log.parent.mkdir(parents=True, exist_ok=True)
    out_path = log if log != Path(os.devnull) else None
    capture = open(out_path, "w+b") if out_path else tempfile.TemporaryFile()
    with capture:
        try:
            proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=capture, stderr=subprocess.STDOUT,
                cwd=cwd, env={**os.environ, **(env or {})}, start_new_session=True,
            )
        except OSError as exc:
            raise ToolError(f"could not start {argv[0]}: {exc.strerror or exc}. Fix: {REPAIR}") from exc
        _active.add(proc)
        timed_out = False
        try:
            proc.wait(max(timeout, 0.1))
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            _kill(proc)
            _active.discard(proc)
        capture.seek(0)
        output = capture.read().decode("utf-8", "replace")
    if timed_out and not ends_by_timeout:
        raise ToolTimeout(f"{Path(argv[0]).name} did not finish within {timeout:.0f}s")
    if not timed_out and ok is not None and proc.returncode not in ok:
        tail = "\n".join(output.strip().splitlines()[-50:])
        last = tail.splitlines()[-1][:300] if tail else "no output"
        raise ToolError(with_advice(f"{Path(argv[0]).name} exited with code {proc.returncode}: {last}", tail))
    return output


def track(child: subprocess.Popen) -> None:
    """Have ``child`` killed with everything else when the phase ends."""
    _active.add(child)


def untrack(child: subprocess.Popen) -> None:
    _kill(child)
    _active.discard(child)


@contextmanager
def background(argv: list[str], log: Path, env: dict[str, str] | None = None, cwd: Path | None = None) -> Iterator[subprocess.Popen]:
    """Run a server for as long as the ``with`` block lasts."""
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("wb") as out:
        try:
            child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT, cwd=cwd,
                                     env={**os.environ, **(env or {})}, start_new_session=True)
        except OSError as exc:
            raise ToolError(f"could not start {argv[0]}: {exc.strerror or exc}. Fix: {REPAIR}") from exc
    track(child)
    try:
        yield child
    finally:
        untrack(child)


def quick(argv: list[str], timeout: float = 15) -> str:
    """Best-effort short command, for version strings and device queries. Never raises."""
    try:
        done = subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout
        )
        return done.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return ""


class Deadline:
    """Share one phase's time between several steps."""

    def __init__(self, seconds: float):
        self._end = time.monotonic() + seconds

    @property
    def remaining(self) -> float:
        return self._end - time.monotonic()

    @property
    def left(self) -> float:
        left = self.remaining
        if left <= 0:
            raise ToolTimeout("the phase used up its time")
        return left


def installed_version(name: str) -> str | None:
    """The version `argus install` recorded for a tool it installed."""
    try:
        return json.loads((tools_home() / "installed.json").read_text()).get(name)
    except (OSError, ValueError, AttributeError):
        return None
