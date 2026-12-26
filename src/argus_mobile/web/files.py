"""Read-only views of an app's insides: its manifest or property list, and the files the tools unpacked.

Names and contents come from an app nobody vouches for, so everything here is sent as text inside JSON, never as a page,
and no path can leave the scan's own folder.
"""

from __future__ import annotations

import os
import plistlib
import zipfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

from .. import appfiles, archive, axml

TEXT_LIMIT = 1 << 20
ENTRY_LIMIT = 5000
SEARCH_FILES, SEARCH_HITS = 60_000, 300


class NotShown(Exception):
    """There is a file, but not one that can be read as text."""


def descriptor(app: Path, artifacts: Path) -> dict[str, str]:
    """The manifest or Info.plist as readable text."""
    with zipfile.ZipFile(app) as zf:
        if app.suffix == ".ipa":
            plist = archive.load_plist(archive.read_member(zf, archive.app_dir(zf) + "Info.plist"))
            return {"name": "Info.plist", "text": plistlib.dumps(plist, sort_keys=True).decode("utf-8", "replace"), "source": ""}
        # apktool also knows the names behind resource numbers.
        decoded = next(artifacts.glob("apktool*/**/AndroidManifest.xml"), None) if artifacts.is_dir() else None
        if decoded and decoded.stat().st_size and not decoded.is_symlink():
            text = decoded.read_bytes()[:TEXT_LIMIT].decode("utf-8", "replace")
            if not axml.is_axml(text.encode()[:4]):
                return {"name": "AndroidManifest.xml", "text": text, "source": "decoded by Apktool"}
        return {"name": "AndroidManifest.xml", "text": pretty(archive.manifest(zf)), "source": "decoded by Argus"}


def configuration(run_dir: Path) -> list[dict[str, str]]:
    """The other readable settings files the engine kept: network rules, texts, entitlements."""
    shown = []
    for kind, path in appfiles.load(run_dir)[1].items():
        if kind not in ("manifest", "info_plist") and Path(path).is_file():
            with open(path, "rb") as fh:
                shown.append({"name": Path(path).name, "text": fh.read(TEXT_LIMIT).decode("utf-8", "replace")})
    return shown


def pretty(root: ET.Element) -> str:
    """Indented XML, with one attribute per line where there are several."""
    lines = ['<?xml version="1.0" encoding="utf-8"?>']
    stack: list[tuple[ET.Element | str, int]] = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        pad = "    " * depth
        if isinstance(node, str):
            lines.append(pad + node)
            continue
        attrs = [f"{k.replace(axml.ANDROID, 'android:')}={quoteattr(v)}" for k, v in node.attrib.items()]
        if depth == 0:
            attrs.insert(0, 'xmlns:android="http://schemas.android.com/apk/res/android"')
        joint = " " if len(attrs) < 3 else f"\n{pad}    "
        head = f"<{node.tag}" + "".join(joint + a for a in attrs)
        text = escape((node.text or "").strip())
        if len(node):
            lines.append(f"{pad}{head}>" + text)
            stack.append((f"</{node.tag}>", depth))
            stack += [(child, depth + 1) for child in reversed(node)]
        else:
            lines.append(f"{pad}{head}>{text}</{node.tag}>" if text else f"{pad}{head} />")
    return "\n".join(lines) + "\n"


def inside(root: Path, relative: str) -> Path:
    """The path below ``root``, or FileNotFoundError if it would be anywhere else."""
    base = root.resolve()
    try:
        path = (base / relative.lstrip("/")).resolve()
    except (OSError, ValueError, RuntimeError):
        raise FileNotFoundError(relative) from None
    if not path.is_relative_to(base) or not path.exists():
        raise FileNotFoundError(relative)
    return path


def listing(root: Path, relative: str) -> dict[str, Any]:
    folder = inside(root, relative)
    if not folder.is_dir():
        raise FileNotFoundError(relative)
    entries = []
    for path in folder.iterdir():
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            continue
        entries.append({"name": path.name, "folder": path.is_dir(), "size": path.stat().st_size if path.is_file() else 0})
        if len(entries) >= ENTRY_LIMIT:
            break
    entries.sort(key=lambda e: (not e["folder"], e["name"].lower()))
    return {"entries": entries, "cut": len(entries) >= ENTRY_LIMIT}


def text(root: Path, relative: str) -> dict[str, Any]:
    path = inside(root, relative)
    if not path.is_file():
        raise FileNotFoundError(relative)
    with path.open("rb") as fh:
        data = fh.read(TEXT_LIMIT)
    if axml.is_axml(data):
        try:
            return {"text": pretty(axml.parse(data)), "cut": False, "size": path.stat().st_size}
        except axml.AxmlError as exc:
            raise NotShown(f"This binary XML cannot be read: {exc}") from exc
    if data[:8] == b"bplist00":
        try:
            return {"text": plistlib.dumps(plistlib.loads(data)).decode(), "cut": False, "size": path.stat().st_size}
        except Exception as exc:  # plistlib raises many kinds for damaged files
            raise NotShown("This property list cannot be read.") from exc
    if b"\0" in data[:8192]:
        raise NotShown("This is a binary file, so there is no text to show.")
    return {"text": data.decode("utf-8", "replace"), "cut": path.stat().st_size > TEXT_LIMIT, "size": path.stat().st_size}


def search(root: Path, query: str) -> dict[str, Any]:
    """Files whose name or text contains ``query``, whatever the case."""
    needle, hits, seen = query.lower().encode(), [], 0
    base = root.resolve()
    for folder, folders, names in os.walk(base):
        folders.sort(key=lambda name: (name != "jadx", name))  # Java is easier to read than smali
        for name in sorted(names):
            path, seen = Path(folder, name), seen + 1
            if seen > SEARCH_FILES or len(hits) >= SEARCH_HITS:
                return {"hits": hits, "cut": True}
            if path.is_symlink() or not path.is_file():
                continue
            where = str(path.relative_to(base))
            if query.lower() in name.lower():
                hits.append({"path": where, "line": 0, "text": ""})
            if path.stat().st_size > 4 * TEXT_LIMIT:
                continue
            data = path.read_bytes()
            if needle not in data.lower() or b"\0" in data[:8192]:
                continue
            for number, line in enumerate(data.split(b"\n"), 1):
                if needle in line.lower():
                    at = max(0, line.lower().index(needle) - 60)
                    hits.append({"path": where, "line": number, "text": line[at : at + 200].decode("utf-8", "replace").strip()})
                    if sum(h["path"] == where for h in hits[-4:]) >= 4:
                        break
    return {"hits": hits, "cut": False}

