"""Compare installed tools with their latest release. Never fails a run: no network means 'unknown'."""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Iterable

from . import installer
from .tools.base import Tool

TIMEOUT = 8
_UNSTABLE = re.compile(r"(?i)(alpha|beta|rc|dev|pre|nightly|wip|continuous)")


@dataclass
class VersionInfo:
    id: str
    name: str
    installed: str | None
    latest: str | None
    outdated: bool | None  # None means unknown


def key(version: str) -> tuple[int, ...]:
    match = re.search(r"\d+(?:[._]\d+)*", version)
    parts = [int(p) for p in re.split(r"[._]", match.group(0))] if match else []
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _open(url: str, method: str = "GET") -> tuple[str, bytes]:
    request = urllib.request.Request(url, method=method, headers={"User-Agent": "argus-mobile"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as reply:
        return reply.geturl(), reply.read(64 << 20) if method == "GET" else b""


def allows(spec: str | None, python: tuple[int, ...] = sys.version_info[:3]) -> bool:
    """Whether a ``requires_python`` such as ``>=3.10,<4`` accepts this Python."""
    for clause in (spec or "").replace(" ", "").split(","):
        match = re.fullmatch(r"(>=|<=|==|!=|~=|>|<)([\d.]+)(\.\*)?", clause)
        if not match:
            continue
        sign, wanted = match[1], tuple(int(n) for n in match[2].strip(".").split("."))
        have = tuple(python[:len(wanted)]) if sign in ("==", "!=") or match[3] else tuple(python)
        if not {">=": have >= wanted, "<=": have[:len(wanted)] <= wanted, ">": have[:len(wanted)] > wanted, "<": have < wanted,
                "==": have == wanted, "!=": have != wanted,
                "~=": have >= wanted and have[:len(wanted) - 1] == wanted[:-1]}[sign]:
            return False
    return True


def pypi_latest(package: str) -> str:
    """The newest release that pip would install here. A newer one that needs another Python is no update."""
    data = json.loads(_open(f"https://pypi.org/pypi/{package}/json")[1])
    if allows(data["info"].get("requires_python")):
        return data["info"]["version"]
    usable = [v for v, files in data.get("releases", {}).items() if not re.search(r"[a-z]", v.replace("post", ""))
              and any(not f.get("yanked") and allows(f.get("requires_python")) for f in files)]
    return max(usable, key=key)


def npm_latest(package: str) -> str:
    return json.loads(_open(f"https://registry.npmjs.org/{package}/latest")[1])["version"]


def github_latest(source: str) -> str:
    """The release GitHub marks as latest.

    The redirect needs no API quota. Tags are only a fallback. Some projects carry old tags that sort
    above their real releases, so a source can end in ``@prefix`` to say which tags count.
    """
    repo, _, prefix = source.partition("@")
    try:
        url, _ = _open(f"https://github.com/{repo}/releases/latest", "HEAD")
        if "/releases/tag/" in url and (tag := urllib.request.unquote(url.split("/releases/tag/", 1)[1])).startswith(prefix):
            return tag
    except (urllib.error.URLError, OSError):
        pass
    return newest_tag(t for t in github_tags(repo) if t.startswith(prefix))


def github_tags(repo: str) -> list[str]:
    """What ``git ls-remote --tags`` asks for, without needing git or the API's quota."""
    _, body = _open(f"https://github.com/{repo}.git/info/refs?service=git-upload-pack")
    text = body.decode("utf-8", "replace")
    return [tag for tag in re.findall(r"refs/tags/([^\s\0]+)", text) if not tag.endswith("^{}")]


def newest_tag(tags: Iterable[str]) -> str:
    stable = [t for t in tags if key(t) and not _UNSTABLE.search(t)]
    if not stable:
        raise ValueError("no usable tags")
    return max(stable, key=key)


def latest(source: str) -> str | None:
    kind, _, name = source.partition(":")
    try:
        return {"pypi": pypi_latest, "github": github_latest, "npm": npm_latest}[kind](name)
    except (urllib.error.URLError, OSError, ValueError, KeyError):
        return None


def plain(version: str) -> str:
    """``v1.5.7`` and ``Ghidra_12.2_build`` as people write them."""
    match = re.search(r"\d+(?:[._]\d+)*(?:[-+.]?[A-Za-z0-9]+)*", version)
    return re.sub(r"_[A-Za-z]\w*$", "", match.group(0)) if match else version


def check(tools: Iterable[Tool], online: bool = True) -> list[VersionInfo]:
    """Installed and latest version of every installed tool."""

    def one(tool: Tool) -> VersionInfo:
        installed = tool.version() if tool.is_installed() else None
        newest = latest(tool.latest) if online and tool.latest else None
        if tool.id in installer.held():
            newest = None  # The newest one does not start on this system, so do not suggest it.
        outdated = key(installed) < key(newest) if installed and newest and key(newest) else None
        if newest:
            newest = plain(newest)
        return VersionInfo(tool.id, tool.name, installed, newest, outdated)

    chosen = [t for t in tools if t.binaries]
    with ThreadPoolExecutor(6) as pool:
        return list(pool.map(one, chosen))
