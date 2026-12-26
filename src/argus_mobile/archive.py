"""Validate the file the user gave us and read things out of it safely."""

from __future__ import annotations

import hashlib
import plistlib
import re
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from xml.parsers.expat import ExpatError

from . import axml
from .model import Target

MANIFEST_LIMIT = 32 * 1024 * 1024
EXTRACT_FILES, EXTRACT_BYTES = 50_000, 4 * 1024**3
_APP_PLIST = re.compile(r"Payload/[^/]+\.app/Info\.plist")


class InvalidTarget(ValueError):
    pass


def digests(path: Path) -> tuple[str, str]:
    sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            sha.update(chunk)
            md5.update(chunk)
    return sha.hexdigest(), md5.hexdigest()


def read_member(zf: zipfile.ZipFile, name: str, limit: int = MANIFEST_LIMIT) -> bytes:
    """Read at most ``limit`` bytes, whatever size the archive claims."""
    with zf.open(name) as fh:
        return fh.read(limit)


def load_plist(data: bytes) -> dict:
    try:
        value = plistlib.loads(data)
    except (plistlib.InvalidFileException, ExpatError, ValueError, OverflowError, IndexError) as exc:
        raise InvalidTarget(f"Info.plist cannot be parsed: {exc}") from exc
    if not isinstance(value, dict):
        raise InvalidTarget("Info.plist is not a dictionary")
    return value


def manifest(zf: zipfile.ZipFile) -> axml.ET.Element:
    return axml.parse(read_member(zf, "AndroidManifest.xml"))


def app_dir(zf: zipfile.ZipFile) -> str:
    """The ``Payload/Name.app/`` prefix of an IPA."""
    name = next((n for n in zf.namelist() if _APP_PLIST.fullmatch(n)), None)
    if name is None:
        raise InvalidTarget("no Payload/*.app/Info.plist in the archive")
    return name[: -len("Info.plist")]


def inspect(path: str | Path, expected: str | None = None) -> Target:
    """Identify an APK or IPA, or explain why the file is neither. ``expected`` is 'apk', 'ipa' or 'file'."""
    path = Path(path).expanduser()
    if not path.exists():
        raise InvalidTarget(f"{path} does not exist")
    if not path.is_file():
        raise InvalidTarget(f"{path} is not a file")
    try:
        size = path.stat().st_size
        sha, md5 = digests(path)
    except OSError as exc:
        raise InvalidTarget(f"{path} cannot be read: {exc.strerror}") from exc
    base = dict(path=path.resolve(), sha256=sha, md5=md5, size_bytes=size)
    if expected == "file":
        return Target(platform="file", app_id=path.name, **base)
    if size == 0:
        raise InvalidTarget(f"{path} is empty")
    try:
        with zipfile.ZipFile(path) as zf:
            target = _identify(zf, base)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, OSError, zlib.error) as exc:
        raise InvalidTarget(f"{path.name} is not a valid archive: {exc}") from exc
    found = {"android": "apk", "ios": "ipa"}[target.platform]
    if expected and expected != found:
        raise InvalidTarget(f"{path.name} is an {found.upper()}, not an {expected.upper()}")
    return target


def _identify(zf: zipfile.ZipFile, base: dict) -> Target:
    names = set(zf.namelist())
    has_dex = any(re.fullmatch(r"classes\d*\.dex", n) for n in names)
    if "AndroidManifest.xml" in names and has_dex:
        try:
            root = manifest(zf)
        except axml.AxmlError as exc:
            raise InvalidTarget(f"AndroidManifest.xml cannot be parsed: {exc}") from exc
        return Target(platform="android", app_id=root.get("package", ""),
                      version=root.get(axml.ANDROID + "versionName", ""), **base)
    if any(_APP_PLIST.fullmatch(n) for n in names):
        info = load_plist(read_member(zf, app_dir(zf) + "Info.plist"))
        return Target(platform="ios", app_id=str(info.get("CFBundleIdentifier", "")),
                      version=str(info.get("CFBundleShortVersionString", "")), **base)
    apks = sorted(n for n in names if n.endswith(".apk"))
    if apks:
        raise InvalidTarget(
            f"this is a bundle of split APKs (APKS/XAPK). Unzip it and scan the base APK, for example {apks[0]}"
        )
    if any(n.startswith("base/manifest/") for n in names):
        raise InvalidTarget("this is an Android App Bundle (AAB). Build an APK from it with bundletool first")
    if "AndroidManifest.xml" in names:
        raise InvalidTarget("the APK has no classes.dex; if it is a split, scan the base APK")
    raise InvalidTarget("the archive is neither an APK nor an IPA")


def extract(path: Path, dest: Path) -> Path:
    """Unpack the archive, refusing entries that leave ``dest`` and archives that are absurdly large."""
    total = 0
    with zipfile.ZipFile(path) as zf:
        members = zf.infolist()
        if len(members) > EXTRACT_FILES:
            raise InvalidTarget(f"the archive has more than {EXTRACT_FILES} entries")
        for info in members:
            parts = PurePosixPath(info.filename.replace("\\", "/")).parts
            if info.is_dir() or not parts or ".." in parts or parts[0].startswith("/"):
                continue
            out = dest.joinpath(*parts)
            try:
                out.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, out.open("wb") as dst:
                    while chunk := src.read(1 << 20):
                        total += len(chunk)
                        if total > EXTRACT_BYTES:
                            raise InvalidTarget("the archive unpacks to more than 4 GB")
                        dst.write(chunk)
            except (FileExistsError, NotADirectoryError, IsADirectoryError):
                continue  # clashing names, a common anti-analysis trick
    return dest
