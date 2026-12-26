"""Build small APKs and IPAs with known problems, so tests need no downloads."""

from __future__ import annotations

import plistlib
import struct
import zipfile
from pathlib import Path

NS = "http://schemas.android.com/apk/res/android"
IDS = {"name": 0x01010003, "debuggable": 0x0101000F, "exported": 0x01010010, "minSdkVersion": 0x0101020C,
       "targetSdkVersion": 0x01010270, "allowBackup": 0x01010280, "usesCleartextTraffic": 0x010104EC,
       "permission": 0x01010006, "versionName": 0x0101021C}

# Assembled at run time so that secret scanners do not flag this repository.
AWS = "AKIA" + "Q7RZ2MNB4XCV6LPT"
GOOGLE = "AIza" + "SyD3x9Kq0Lm2Np4Rs6Tu8Vw1Xy3Za5Bc7De"
PRIVATE = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow\n-----END RSA " + "PRIVATE KEY-----"
RANDOM = "q9Zx7Lw2" + "Vb4Nm8Kc1Rt6Yp3Hs5Jd0GfW"


def axml(tree) -> bytes:
    """Encode ('tag', {attr: value}, [children]) as Android binary XML.

    A bool or int becomes a typed value. A name that starts with ':' has no namespace.
    """
    strings: list[str] = list(IDS)  # names with resource ids must come first

    def index(text: str) -> int:
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    ns = index(NS)
    body = b""

    def element(node) -> None:
        nonlocal body
        tag, attrs, children = (*node, [])[:3] if len(node) == 2 else node
        packed = b""
        for key, value in attrs.items():
            space, key = (0xFFFFFFFF, key[1:]) if key.startswith(":") else (ns, key)
            if isinstance(value, bool):
                raw, kind, data = 0xFFFFFFFF, 0x12, 0xFFFFFFFF if value else 0
            elif isinstance(value, int):
                raw, kind, data = 0xFFFFFFFF, 0x10, value
            else:
                raw = data = index(value)
                kind = 0x03
            packed += struct.pack("<IIIHBBI", space, index(key), raw, 8, 0, kind, data)
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, index(tag), 20, 20, len(attrs), 0, 0, 0)
        body += struct.pack("<HHIII", 0x0102, 16, 16 + len(ext) + len(packed), 1, 0xFFFFFFFF) + ext + packed
        for child in children:
            element(child)
        body += struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, index(tag))

    element(tree)
    data, offsets = b"", []
    for text in strings:
        offsets.append(len(data))
        data += struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\0\0"
    data += b"\0" * (-len(data) % 4)
    start = 28 + 4 * len(offsets)
    pool = struct.pack("<HHIIIIII", 1, 28, start + len(data), len(offsets), 0, 0, start, 0)
    pool += struct.pack(f"<{len(offsets)}I", *offsets) + data
    ids = struct.pack(f"<HHI{len(IDS)}I", 0x0180, 8, 8 + 4 * len(IDS), *IDS.values())
    return struct.pack("<HHI", 3, 8, 8 + len(pool) + len(ids) + len(body)) + pool + ids + body


def dex(strings: list[str]) -> bytes:
    """Just enough of a DEX file for its string table to be read."""
    table, data = b"", b""
    base = 0x70 + 4 * len(strings)
    for text in strings:
        table += struct.pack("<I", base + len(data))
        raw, n, prefix = text.encode(), len(text), b""
        while n > 0x7F:
            prefix, n = prefix + bytes([n & 0x7F | 0x80]), n >> 7
        data += prefix + bytes([n]) + raw + b"\0"
    header = b"dex\n035\0" + b"\0" * (0x38 - 8) + struct.pack("<II", len(strings), 0x70)
    return header.ljust(0x70, b"\0") + table + data


VULNERABLE = ("manifest", {":package": "com.example.vuln", "versionName": "1.2"}, [
    ("uses-sdk", {"minSdkVersion": 19, "targetSdkVersion": 30}),
    ("application", {"debuggable": True, "allowBackup": True, "usesCleartextTraffic": True}, [
        ("activity", {"name": ".Main"}, [("intent-filter", {}, [
            ("action", {"name": "android.intent.action.MAIN"}),
            ("category", {"name": "android.intent.category.LAUNCHER"})])]),
        ("activity", {"name": ".Admin", "exported": True}),
        ("service", {"name": ".Guarded", "exported": True, "permission": "com.example.P"}),
    ]),
])
CLEAN = ("manifest", {":package": "com.example.clean"}, [
    ("uses-sdk", {"minSdkVersion": 28, "targetSdkVersion": 35}),
    ("application", {"allowBackup": False, "usesCleartextTraffic": False}, [
        ("activity", {"name": ".Main", "exported": False})]),
])


def make_apk(path: Path, manifest=VULNERABLE, files: dict[str, bytes] | None = None, strings=("hello",)) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", axml(manifest))
        zf.writestr("classes.dex", dex(list(strings)))
        for name, data in (files or {}).items():
            zf.writestr(name, data)
    return path


VULNERABLE_PLIST = {
    "CFBundleIdentifier": "com.example.iosvuln", "CFBundleShortVersionString": "3.1", "MinimumOSVersion": "12.0",
    "CFBundleExecutable": "Test", "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
    "CFBundleURLTypes": [{"CFBundleURLSchemes": ["vuln"]}], "UIFileSharingEnabled": True,
}


def profile(debuggable: bool, expires=None) -> bytes:
    import datetime as dt

    data = {"Name": "Dev", "TeamName": "Team", "CreationDate": dt.datetime(2020, 1, 1),
            "ExpirationDate": expires or dt.datetime(2099, 1, 1), "Entitlements": {"get-task-allow": debuggable}}
    return b"\x30\x82junk" + plistlib.dumps(data) + b"signature"


def make_ipa(path: Path, plist=None, provision: bytes | None = None, files: dict[str, bytes] | None = None) -> Path:
    base = "Payload/Test.app/"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(base + "Info.plist", plistlib.dumps(plist or VULNERABLE_PLIST, fmt=plistlib.FMT_BINARY))
        if provision:
            zf.writestr(base + "embedded.mobileprovision", provision)
        for name, data in (files or {}).items():
            zf.writestr(base + name, data)
    return path
