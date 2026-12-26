"""Package details and readable copies of an app's configuration, kept in every results folder.

This runs before the first phase and needs no tool, so the details are there even if every tool fails.
"""

from __future__ import annotations

import json
import plistlib
import re
import zipfile
from pathlib import Path
from typing import Any

from . import appinfo, archive, axml
from .checks.misconfig import provisioning_profile
from .model import RunConfig, Target
from .resources import Resources

ANDROID_URI = axml.ANDROID.strip("{}")
CONFIG_FILES = 60


def table(zf: zipfile.ZipFile) -> Resources | None:
    try:
        return Resources(archive.read_member(zf, "resources.arsc", appinfo.ARSC_LIMIT))
    except Exception:  # missing or damaged on purpose; names then stay as numbers
        return None


def xml_text(root: axml.ET.Element, names: dict[int, str]) -> str:
    """Indented XML with resource numbers turned back into names."""
    axml.ET.register_namespace("android", ANDROID_URI)
    for element in root.iter():
        for key, value in element.attrib.items():
            if (match := re.fullmatch(r"@0x([0-9a-f]{8})", value)) and (known := names.get(int(match.group(1), 16))):
                element.set(key, f"@{known}")
    axml.ET.indent(root, "    ")
    text = axml.ET.tostring(root, encoding="unicode")
    # Characters XML does not allow would stop a browser or editor from opening the file.
    return '<?xml version="1.0" encoding="utf-8"?>\n' + re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text) + "\n"


def _android(zf: zipfile.ZipFile, folder: Path) -> dict[str, str]:
    resources = table(zf)
    names = resources.names() if resources else {}
    written = {}

    def write(key: str, name: str, text: str) -> None:
        path = folder / name
        path.write_text(text, encoding="utf-8", errors="replace")
        written[key] = str(path)

    write("manifest", "AndroidManifest.xml", xml_text(archive.manifest(zf), names))
    extra = [n for n in zf.namelist() if re.fullmatch(r"res/[^/]+/[^/]+\.xml", n)]
    count = 0
    for name in extra:
        try:
            root = axml.parse(archive.read_member(zf, name, 1 << 20))
        except (axml.AxmlError, KeyError, zipfile.BadZipFile, RuntimeError, OSError):
            continue
        if root.tag == "network-security-config":
            write("network_config", "network_security_config.xml", xml_text(root, names))
        elif root.tag in ("paths", "data-extraction-rules", "full-backup-content") and count < CONFIG_FILES:
            count += 1
            write(f"{root.tag}_{count}", f"{root.tag}-{count}.xml", xml_text(root, names))
    if resources:
        strings = axml.ET.Element("resources")
        for ident, name in names.items():
            if name.startswith("string/"):
                axml.ET.SubElement(strings, "string", name=name[7:]).text = resources.text(ident)
        if len(strings):
            write("strings", "strings.xml", xml_text(strings, {}))
    return written


def _ios(zf: zipfile.ZipFile, folder: Path) -> dict[str, str]:
    base, written = archive.app_dir(zf), {}

    def write(key: str, name: str, value: Any) -> None:
        path = folder / name
        path.write_bytes(plistlib.dumps(value, sort_keys=False))
        written[key] = str(path)

    write("info_plist", "Info.plist", archive.load_plist(archive.read_member(zf, base + "Info.plist")))
    names = set(zf.namelist())
    if base + "embedded.mobileprovision" in names:
        profile = provisioning_profile(archive.read_member(zf, base + "embedded.mobileprovision"))
        if profile:
            write("profile", "embedded-profile.plist", profile)
            if isinstance(profile.get("Entitlements"), dict):
                write("entitlements", "entitlements.plist", profile["Entitlements"])
    for key, name in (("google_services", "GoogleService-Info.plist"), ("privacy", "PrivacyInfo.xcprivacy")):
        if base + name in names:
            write(key, name, archive.load_plist(archive.read_member(zf, base + name)))
    return written


def save(target: Target, config: RunConfig) -> None:
    """Write app/app.json, the icon and the readable files. Whatever cannot be read is left out."""
    if target.platform not in ("android", "ios"):
        return
    folder = config.run_dir / "app"
    folder.mkdir(parents=True, exist_ok=True)
    info: dict[str, Any] = {}
    try:
        info, icon = appinfo.describe(target)
        if icon and (kind := appinfo.image_type(icon)):
            path = folder / f"icon.{kind.rpartition('/')[2]}"
            path.write_bytes(icon)
            info["icon"] = str(path)
    except Exception as exc:
        info["error"] = f"package details could not be read: {exc}"[:300]
    files: dict[str, str] = {}
    try:
        with zipfile.ZipFile(target.path) as zf:
            files = {"android": _android, "ios": _ios}[target.platform](zf, folder)
    except Exception as exc:
        info["error"] = f"the app's configuration could not be read: {exc}"[:300]
    (folder / "app.json").write_text(json.dumps({"info": info, "files": files}, indent=1, default=str), encoding="utf-8")


def load(run_dir: Path) -> tuple[dict[str, Any], dict[str, str]]:
    """What ``save`` kept: package details, and the readable files by kind."""
    try:
        data = json.loads((run_dir / "app" / "app.json").read_text(encoding="utf-8"))
        return data["info"], data["files"]
    except (OSError, ValueError, KeyError):
        return {}, {}
