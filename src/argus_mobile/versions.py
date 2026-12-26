"""Compare installed tools with their latest release. Never fails a run: no network means 'unknown'."""

from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Iterable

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
        return reply.geturl(), reply.read(8 << 20) if method == "GET" else b""


def pypi_latest(package: str) -> str:
    return json.loads(_open(f"https://pypi.org/pypi/{package}/json")[1])["info"]["version"]


def github_latest(repo: str) -> str:
    """The release GitHub marks as latest.

    The redirect needs no API quota. Tags are only a fallback: some projects carry stray tags
    that sort above their real releases, so a version much newer than the rest is not trusted.
    """
    try:
        url, _ = _open(f"https://github.com/{repo}/releases/latest", "HEAD")
        if "/releases/tag/" in url:
            return urllib.request.unquote(url.split("/releases/tag/", 1)[1])
    except (urllib.error.URLError, OSError):
        pass
    done = subprocess.run(
        ["git", "ls-remote", "--tags", "--refs", f"https://github.com/{repo}"],
        capture_output=True, text=True, timeout=TIMEOUT * 3, check=True, stdin=subprocess.DEVNULL,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )
    return newest_tag([line.split("refs/tags/", 1)[1] for line in done.stdout.splitlines() if "refs/tags/" in line])


def newest_tag(tags: Iterable[str]) -> str:
    stable = [t for t in tags if key(t) and not _UNSTABLE.search(t)]
    if not stable:
        raise ValueError("no usable tags")
    majors: dict[int, int] = {}
    for tag in stable:
        majors[key(tag)[0]] = majors.get(key(tag)[0], 0) + 1
    ordered = sorted(majors)
    # Drop a leading major that jumps far beyond the previous one, such as date-style v20.08 after v3.
    while len(ordered) > 1 and ordered[-1] > ordered[-2] + 10 and majors[ordered[-1]] < sum(majors.values()) / 2:
        ordered.pop()
    return max((t for t in stable if key(t)[0] == ordered[-1]), key=key)


def latest(source: str) -> str | None:
    kind, _, name = source.partition(":")
    try:
        return {"pypi": pypi_latest, "github": github_latest}[kind](name)
    except (urllib.error.URLError, OSError, ValueError, KeyError, subprocess.SubprocessError):
        return None


def check(tools: Iterable[Tool], online: bool = True) -> list[VersionInfo]:
    """Installed and latest version of every installed tool."""

    def one(tool: Tool) -> VersionInfo:
        installed = tool.version() if tool.is_installed() else None
        newest = latest(tool.latest) if online and tool.latest else None
        outdated = key(installed) < key(newest) if installed and newest and key(newest) else None
        if newest:
            newest = re.sub(r"^\D*(?=\d)", "", newest)
        return VersionInfo(tool.id, tool.name, installed, newest, outdated)

    chosen = [t for t in tools if t.binaries]
    with ThreadPoolExecutor(6) as pool:
        return list(pool.map(one, chosen))
