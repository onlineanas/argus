"""Uploaded apps and their results on disk. One folder per scan; no database."""

from __future__ import annotations

import json
import re
import secrets
import shutil
import threading
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import appinfo, archive, identify, report
from ..checks import protections
from ..manager import write_atomic
from ..model import SEVERITIES, PhaseResult, Target

ACTIVE = ("queued", "running")
REPORTS = {"html": "text/html", "md": "text/markdown", "json": "application/json", "sarif": "application/sarif+json"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


class Scan:
    """``meta.json`` is written only by the server; everything under ``run`` only by the worker."""

    def __init__(self, folder: Path):
        self.folder, self.id, self.run_dir = folder, folder.name, folder / "run"
        self.lock = threading.RLock()

    @property
    def meta(self) -> dict[str, Any]:
        return read_json(self.folder / "meta.json")

    def update(self, **changes: Any) -> dict[str, Any]:
        with self.lock:
            meta = {**self.meta, **changes}
            write_atomic(self.folder / "meta.json", json.dumps(meta))
            return meta

    @property
    def status(self) -> str:
        return self.meta.get("status", "failed")

    @property
    def app(self) -> Path:
        return next(self.folder.glob("app.*"))

    def results(self) -> dict[str, Any]:
        """The finished report or, while a scan runs, what is known so far."""
        finished = read_json(self.run_dir / "report.json")
        progress = read_json(self.run_dir / "track.json")
        # Written by the engine: which way of running the tool it is trying now.
        progress["step"] = (read_json(self.run_dir / "progress.json").get("running") or {}).get("step", "")
        if finished:
            return {**finished, "progress": progress, "complete": True}
        state = read_json(self.run_dir / "state.json")
        phases = state.get("phases") or []
        done = [PhaseResult.from_dict(p) for p in phases]
        items = report.extracted(done)
        findings = report.combine([f for p in done for f in p.findings], items)
        counts = Counter(f["severity"] for f in findings)
        return {"phases": [{k: v for k, v in p.items() if k not in ("findings", "extracted")} for p in phases], "findings": findings,
                "summary": {s: counts[s] for s in SEVERITIES}, "progress": progress, "complete": False,
                "protections": protections.load(done),
                "extracted": [i.to_dict() for i in items], "categories": identify.listing(items),
                "facts": {k: v for p in phases for k, v in (p.get("facts") or {}).items()}}


class Store:
    def __init__(self, home: Path):
        self.home, self.scans_dir = home, home / "scans"
        self.scans_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.home.chmod(0o700)  # uploads and results are confidential
        self._scans: dict[str, Scan] = {}
        self._lock = threading.Lock()
        for leftover in self.scans_dir.glob("upload-*"):
            shutil.rmtree(leftover, ignore_errors=True)
        for folder in self.scans_dir.iterdir():
            if (folder / "meta.json").is_file():
                self._scans[folder.name] = Scan(folder)

    def get(self, scan_id: str) -> Scan | None:
        return self._scans.get(scan_id)

    def all(self) -> list[Scan]:
        with self._lock:
            scans = list(self._scans.values())
        return sorted(scans, key=lambda s: s.meta.get("created", ""), reverse=True)

    def new_folder(self) -> Path:
        folder = self.scans_dir / f"upload-{secrets.token_hex(8)}"
        folder.mkdir(mode=0o700)
        return folder

    def add(self, folder: Path, filename: str) -> Scan:
        """Take in a finished upload. Raises InvalidTarget when it is not an app."""
        target = archive.inspect(folder / "upload")
        info, icon = self._describe(target)
        (folder / "upload").rename(folder / ("app.apk" if target.platform == "android" else "app.ipa"))
        if icon:
            (folder / "icon").write_bytes(icon)
        meta = {"filename": clean_name(filename), "created": now(), "status": "ready", "info": info, "icon": bool(icon)}
        write_atomic(folder / "meta.json", json.dumps(meta))
        final = self.scans_dir / folder.name.removeprefix("upload-")
        folder.rename(final)
        scan = Scan(final)
        with self._lock:
            self._scans[scan.id] = scan
        return scan

    @staticmethod
    def _describe(target: Target) -> tuple[dict[str, Any], bytes | None]:
        try:
            return appinfo.describe(target)
        except (ValueError, KeyError, TypeError, RuntimeError, OSError, zipfile.BadZipFile, NotImplementedError) as exc:
            # The scan can still run; only the details page is poorer.
            return {"platform": target.platform, "app_id": target.app_id, "version": target.version, "name": target.app_id,
                    "sha256": target.sha256, "sha1": appinfo.sha1(target.path), "md5": target.md5,
                    "size_bytes": target.size_bytes, "notice": f"Some app details could not be read: {exc}"[:300]}, None

    def delete(self, scan: Scan) -> None:
        with self._lock:
            self._scans.pop(scan.id, None)
        shutil.rmtree(scan.folder, ignore_errors=True)


def clean_name(name: str) -> str:
    """For display only; it is never used as a path."""
    name = re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "", name.replace("\\", "/").rsplit("/", 1)[-1]).strip()
    return name[:200] or "app"
