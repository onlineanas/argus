"""Helpers the tool adapters share."""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .. import archive
from ..model import Finding, PhaseSkipped, RunConfig, Target, ToolError

# Bundled libraries. Their issues are rarely the app developer's to fix, so they rank below app code.
_LIBRARY = re.compile(
    r"(^|/)(android/support|androidx|com/google|com/android/volley|kotlin|kotlinx|okhttp3|okio|retrofit2|dagger|io/reactivex"
    r"|com/facebook|com/squareup|com/bumptech|org/apache|org/jetbrains|org/intellij|com/airbnb|io/flutter|javax|junit)/"
)


def is_library(path: str) -> bool:
    return bool(_LIBRARY.search(path))


def own_code(root: Path) -> list[Path]:
    """The fewest folders and files under ``root`` that leave out bundled libraries, or all of it if that is everything.

    Source scanners spend most of their time on libraries, whose results rank as information anyway.
    """

    def walk(folder: Path) -> tuple[list[Path], bool]:
        kept, whole = [], True
        for child in sorted(folder.iterdir()):
            if is_library(f"{child.relative_to(root)}/"):
                whole = False
            elif child.is_dir():
                inner, complete = walk(child)
                kept += inner
                whole = whole and complete
            else:
                kept.append(child)
        return ([folder] if whole and kept else kept), whole

    return walk(root)[0] or [root]


def read_json(path: Path, tool: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except FileNotFoundError as exc:
        raise ToolError(f"{tool} finished without writing its report") from exc
    except json.JSONDecodeError as exc:
        raise ToolError(f"{tool} wrote a report that is not valid JSON: {exc}") from exc


def json_lines(text: str) -> Iterable[dict]:
    for line in text.splitlines():
        if line.startswith("{"):
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def last_json(text: str) -> Any:
    """The JSON object in output that also carries warnings."""
    for line in reversed(text.splitlines()):
        if line.startswith(("{", "[")):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    raise ToolError("no JSON in the output")


def locations(paths: Iterable[str], limit: int = 5) -> str:
    unique = list(dict.fromkeys(p for p in paths if p))
    more = f" and {len(unique) - limit} more" if len(unique) > limit else ""
    return ", ".join(unique[:limit]) + more


def merge(findings: Iterable[Finding]) -> list[Finding]:
    """Collapse repeats of one rule into a single finding that lists its places."""
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.id, f.severity, f.title), []).append(f)
    out = []
    for group in groups.values():
        first = group[0]
        if len(group) > 1:
            first.title += f" ({len(group)} places)"
            first.location = locations(f.location for f in group)
        out.append(first)
    return out


def sources(config: RunConfig) -> Path:
    """Java source from the JADX phase."""
    path = config.artifacts.get("jadx_sources")
    if not path or not Path(path).is_dir():
        raise PhaseSkipped("needs the Java source that the JADX phase produces, and that phase did not finish")
    return Path(path)


def unpacked(target: Target, config: RunConfig) -> Path:
    """The archive's contents, extracted once and shared by the tools that need files on disk."""
    path = config.artifacts.get("unpacked")
    if path and Path(path).is_dir():
        return Path(path)
    dest = config.workdir("unpacked")
    archive.extract(target.path, dest)
    config.artifacts["unpacked"] = str(dest)
    return dest


def local_copy(target: Target, folder: Path) -> Path:
    """A copy with a plain name, for tools that pass the file name to a shell or a container."""
    dest = folder / ("target.apk" if target.platform == "android" else "target.ipa")
    shutil.copyfile(target.path, dest)
    dest.chmod(0o644)
    return dest


def fresh(folder: Path) -> Path:
    """An empty folder, so that a resumed run never reads stale output."""
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    return folder
