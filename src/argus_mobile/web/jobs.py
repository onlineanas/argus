"""Child processes of the web server: the scan queue, and one installation at a time."""

from __future__ import annotations

import subprocess
import sys
import threading
from collections import deque
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..cli import EXIT_INTERRUPTED, EXIT_OK
from .store import ACTIVE, Scan, Store, now

STOP_LIMIT = 30


def _stop(child: subprocess.Popen) -> None:
    child.terminate()
    try:
        child.wait(STOP_LIMIT)
    except subprocess.TimeoutExpired:
        child.kill()


class Scans:
    """Runs queued scans in order, ``parallel`` at a time."""

    def __init__(self, store: Store, parallel: int = 1):
        self.store = store
        self.queue: deque[Scan] = deque()
        self.running: dict[str, subprocess.Popen] = {}
        self.stopping: set[str] = set()
        self.wake = threading.Condition()
        self.closed = False
        for scan in reversed(store.all()):
            if scan.status == "queued":
                self.queue.append(scan)
            elif scan.status == "running":
                scan.update(status="interrupted", error="The server stopped during this scan. Resume it to run the rest.")
        self.threads = [threading.Thread(target=self._work, daemon=True) for _ in range(parallel)]
        for thread in self.threads:
            thread.start()

    def add(self, scan: Scan, **changes: Any) -> bool:
        """Queue a scan. False if it is queued or running already."""
        with self.wake:
            if scan.status in ACTIVE or self.closed:
                return False
            for name in ("report.json", "track.json"):
                (scan.run_dir / name).unlink(missing_ok=True)
            scan.update(status="queued", error="", **changes)
            self.queue.append(scan)
            self.wake.notify()
            return True

    def stop(self, scan: Scan) -> None:
        with self.wake:
            if scan in self.queue:
                self.queue.remove(scan)
                scan.update(status="interrupted" if (scan.run_dir / "state.json").exists() else "ready")
                return
            self.stopping.add(scan.id)
            child = self.running.get(scan.id)
        if child:
            child.terminate()

    def _work(self) -> None:
        while True:
            with self.wake:
                while not self.queue and not self.closed:
                    self.wake.wait()
                if self.closed:
                    return
                scan = self.queue.popleft()
                self.stopping.discard(scan.id)
                scan.update(status="running", started=now(), finished=None)
            try:
                changes = self._run(scan)
            except Exception as exc:  # the next scan must still get its turn
                changes = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"[:500]}
            with self.wake:
                self.running.pop(scan.id, None)
                if scan.folder.exists():
                    scan.update(finished=now(), **changes)

    def _run(self, scan: Scan) -> dict[str, Any]:
        log = scan.folder / "worker.log"
        with log.open("wb") as out:
            child = subprocess.Popen([sys.executable, "-m", "argus_mobile.web.worker", str(scan.folder)],
                                     stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT)
        with self.wake:
            self.running[scan.id] = child
            stop_now = scan.id in self.stopping or self.closed
        if stop_now:
            child.terminate()
        code = child.wait()
        if code == EXIT_OK:
            return {"status": "done", "summary": scan.results()["summary"]}
        if code == EXIT_INTERRUPTED or scan.id in self.stopping or self.closed:
            return {"status": "interrupted", "error": "", "summary": scan.results()["summary"]}
        lines = log.read_text(errors="replace").strip().splitlines()
        return {"status": "failed", "error": (lines or [f"the scan ended with code {code}"])[-1][:500]}

    def close(self) -> None:
        with self.wake:
            self.closed = True
            children = list(self.running.values())
            self.wake.notify_all()
        for child in children:
            _stop(child)
        for thread in self.threads:
            thread.join(5)


class Commands:
    """Runs ``argus install`` and ``argus mobsf`` for the Tools page, one after another, and keeps their output."""

    def __init__(self, folder: Path):
        self.log = folder / "command.log"
        self.lock = threading.Lock()
        self.child: subprocess.Popen | None = None
        self.title, self.target = "", ""

    def start(self, title: str, target: str, argv: list[str], after: Callable[[], None]) -> bool:
        with self.lock:
            if self.child and self.child.poll() is None:
                return False
            with self.log.open("wb") as out:
                self.child = subprocess.Popen([sys.executable, "-m", "argus_mobile", *argv], stdin=subprocess.DEVNULL,
                                              stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
            self.title, self.target = title, target
        child = self.child

        def wait() -> None:
            child.wait()
            after()

        threading.Thread(target=wait, daemon=True).start()
        return True

    def status(self) -> dict[str, Any] | None:
        if not self.child:
            return None
        code = self.child.poll()
        text = self.log.read_text(errors="replace")[-20000:] if self.log.exists() else ""
        return {"title": self.title, "target": self.target, "running": code is None, "ok": code == 0, "output": text}

    def close(self) -> None:
        if self.child and self.child.poll() is None:
            _stop(self.child)
