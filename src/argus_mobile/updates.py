"""Which tools have a newer release. Used when Argus starts, by `argus update` and `argus versions`, and by the web interface.

`status()` prints nothing and asks nothing. Without ``refresh`` it reads the last answer from disk and never uses the
network. Only the names of the tools are visible to the servers it asks; nothing about the apps you test is sent.
"""

from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, installer, proc, settings, versions
from .tools import registry

ARGUS_SOURCE = "github:onlineanas/argus"
_lock = threading.Lock()


@dataclass
class Component:
    id: str
    name: str
    installed: str | None
    latest: str | None
    outdated: bool | None  # None means unknown
    update: str  # the command that installs or updates it; empty if Argus does not manage it


@dataclass
class Status:
    checked_at: str | None = None  # when the latest versions were last looked up, in UTC
    components: list[Component] = field(default_factory=list)

    @property
    def outdated(self) -> list[Component]:
        return [c for c in self.components if c.outdated]


def _cache_file() -> Path:
    return proc.tools_home() / "updates.json"


def _read() -> dict:
    try:
        data = json.loads(_cache_file().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(data: dict) -> None:
    path = _cache_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fresh = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}")
        fresh.write_text(json.dumps(data, indent=1), encoding="utf-8")
        fresh.replace(path)
    except OSError:
        pass  # a cache that cannot be written only means asking again


def _stamp() -> str:
    """Changes whenever something was installed or updated."""
    try:
        return f"{__version__} {(proc.tools_home() / 'installed.json').stat().st_mtime_ns}"
    except OSError:
        return __version__


def _sources() -> list[tuple[str, str, str, str]]:
    """(id, name, source, command) of everything with a release to look up."""
    rows = [("argus", "Argus", ARGUS_SOURCE, "argus install --update argus")]
    for tool in registry():
        recipe = installer.ALIASES.get(tool.id, tool.id)
        if tool.binaries or tool.id in installer.RECIPES:
            rows.append((tool.id, tool.name, tool.latest, f"argus install --update {recipe}" if recipe in installer.RECIPES else ""))
    return rows


def _installed() -> dict[str, str | None]:
    recorded = installer.installed()
    tools = {t.id: t for t in registry() if t.binaries}
    found: dict[str, str | None] = {"argus": __version__, "mobsf": recorded.get("mobsf")}
    with ThreadPoolExecutor(8) as pool:
        found.update(zip(tools, pool.map(lambda t: (t.version() or "unknown") if t.is_installed() else None, tools.values()), strict=True))
    return found


def status(refresh: bool = False) -> Status:
    """Installed and latest version of every tool, MobSF and Argus itself. Safe to call from any thread."""
    with _lock:
        cache = _read()
        stamp, have = _stamp(), cache.get("installed")
        if refresh or cache.get("stamp") != stamp or not isinstance(have, dict):
            have = _installed()
        latest = cache.get("latest") if isinstance(cache.get("latest"), dict) else {}
        checked = cache.get("checked_at")
        rows = _sources()
        if refresh:
            wanted = [(id_, source) for id_, _name, source, _cmd in rows if source and have.get(id_)]
            with ThreadPoolExecutor(12) as pool:
                answers = dict(zip([w[0] for w in wanted], pool.map(lambda w: versions.latest(w[1]), wanted), strict=True))
            # A server that did not answer now does not make its earlier answer wrong.
            latest = {**latest, **{k: versions.plain(v) for k, v in answers.items() if v}}
            if any(answers.values()):
                checked = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if refresh or cache.get("stamp") != stamp:
            _write({**cache, "stamp": stamp, "installed": have, "latest": latest, "checked_at": checked})
    components = []
    for id_, name, _source, command in rows:
        mine, newest = have.get(id_), latest.get(id_)
        known = mine and newest and versions.key(newest) and (versions.key(mine) or mine == "latest")
        components.append(Component(id_, name, mine, newest,
                                    versions.key(mine) < versions.key(newest) if known else None, command))
    return Status(checked, components)


class Check:
    """A look for updates that runs beside whatever the user is doing."""

    def __init__(self) -> None:
        self.found: Status | None = None
        self.announced = False
        self._thread = threading.Thread(target=self._work, daemon=True, name="argus-updates")
        self._thread.start()

    def _work(self) -> None:
        try:
            self.found = status(refresh=True)
        except Exception:  # noqa: BLE001 - looking for updates must never disturb the work
            self.found = Status()

    def wait(self, seconds: float) -> Status | None:
        end = time.monotonic() + seconds
        while self._thread.is_alive() and time.monotonic() < end:
            self._thread.join(0.1)
        return self.found


def declined(components: list[Component]) -> bool:
    """Whether the user already said no to exactly these releases."""
    said_no = _read().get("declined")
    return isinstance(said_no, dict) and all(said_no.get(c.id) == c.latest for c in components)


def decline(components: list[Component]) -> None:
    with _lock:
        _write({**_read(), "declined": {c.id: c.latest for c in components}})


def mode(saved: dict | None = None) -> str:
    """ask, auto or never."""
    if os.environ.get("ARGUS_UPDATES") in settings.UPDATES:
        return os.environ["ARGUS_UPDATES"]
    return (saved if saved is not None else settings.load()).get("updates", "ask")


def names(components: list[Component]) -> list[str]:
    """What to pass to installer.install for these."""
    return list(dict.fromkeys(installer.ALIASES.get(c.id, c.id) for c in components if c.update))
