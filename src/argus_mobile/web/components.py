"""What the Tools page shows: every tool, its version, and whether a newer one is out."""

from __future__ import annotations

import threading
from collections.abc import Callable
from typing import Any

from .. import installer, mobsf_server, proc, settings, updates
from ..http import Service, is_local
from ..model import ToolError
from ..tools import registry

DAY = 24 * 3600


class Components:
    def __init__(self, allowed: bool = True, auto_update: Callable[[], None] = lambda: None):
        self.allowed, self.auto_update = allowed, auto_update
        self.checking = threading.Lock()
        self.closed = threading.Event()

    @property
    def online(self) -> bool:
        return self.allowed and updates.mode() != "never"

    def watch(self) -> None:
        """Look for new versions now and once a day, without holding anything else up."""
        def loop() -> None:
            while not self.closed.is_set():
                self.check()
                if self.online and updates.mode() == "auto" and updates.status().outdated:
                    self.auto_update()
                self.closed.wait(DAY)

        if self.allowed:
            threading.Thread(target=loop, daemon=True).start()

    def check(self) -> None:
        if self.online and self.checking.acquire(blocking=False):
            try:
                updates.status(refresh=True)
            finally:
                self.checking.release()

    def check_soon(self) -> None:
        threading.Thread(target=self.check, daemon=True).start()

    def list(self) -> dict[str, Any]:
        status = updates.status()
        known = {c.id: c for c in status.components}
        rows = []
        argus = known.get("argus")
        if argus:
            rows.append({"id": "argus", "name": "Argus", "summary": "This program", "tier": "argus", "license": "MIT",
                         "url": "https://github.com/onlineanas/argus", "present": True, "recipe": "argus",
                         "hint": argus.update or "", **versions_of(argus)})
        for tool in registry(settings.load().get("external_tools")):
            if not (tool.binaries or tool.id in installer.RECIPES):
                continue
            info = known.get(tool.id)
            recipe = installer.ALIASES.get(tool.id, tool.id)
            row = {"id": tool.id, "name": tool.name, "summary": tool.summary, "tier": tool.tier, "license": tool.license,
                   "commercial": tool.commercial, "url": tool.url, "hint": tool.install_hint(),
                   "present": bool(info and info.installed) if tool.id == "mobsf" else tool.is_installed(),
                   "recipe": recipe if recipe in installer.RECIPES else ""}
            rows.append({**row, **versions_of(info)})
        return {"checked_at": status.checked_at, "checking": self.checking.locked(), "online": self.online, "components": rows}


def versions_of(info: Any) -> dict[str, Any]:
    return {"installed": info.installed if info else None, "latest": info.latest if info else None,
            "outdated": info.outdated if info else None}


def mobsf() -> dict[str, Any]:
    """Whether scans can use MobSF right now, and if not, what is missing."""
    saved = settings.load()
    url = saved.get("mobsf_url", "http://127.0.0.1:8000")
    out = {"url": url, "docker": proc.which("docker") is not None, "ready": False, "ours": False, "reason": ""}
    key = settings.api_keys(saved).get("mobsf")
    if out["docker"]:
        try:
            out["ours"] = mobsf_server.running()
        except (mobsf_server.ServerError, installer.InstallError, ToolError) as exc:
            out["docker"], out["reason"] = False, str(exc)
    if not key:
        out["reason"] = out["reason"] or "MobSF has not been started or connected yet"
        return out
    if not is_local(url):
        out["ready"], out["reason"] = True, "a server on another computer; scans need outside services to be allowed"
        return out
    try:
        Service("MobSF", url, {"X-Mobsf-Api-Key": key}, 4).call("GET", "/api/v1/scans")
        out["ready"], out["reason"] = True, ""
    except ToolError as exc:
        out["reason"] = str(exc)
    return out
