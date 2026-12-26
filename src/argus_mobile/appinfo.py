"""Everything the app page shows about a file before any scan has run. Reads the archive, runs nothing."""

from __future__ import annotations

import hashlib
import re
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import Any

from . import archive, axml
from .checks.misconfig import COMPONENTS, provisioning_profile
from .checks.signing import SCHEMES, signing_block
from .model import Target
from .resources import Resources, standard_png

A = axml.ANDROID
ICON_LIMIT = 4 << 20
ARSC_LIMIT = 64 << 20
LIST_LIMIT = 2000

# Android's own "dangerous" permissions: those the user must agree to while the app runs.
DANGEROUS = set("""
ACCEPT_HANDOVER ACCESS_BACKGROUND_LOCATION ACCESS_COARSE_LOCATION ACCESS_FINE_LOCATION ACCESS_MEDIA_LOCATION
ACTIVITY_RECOGNITION ADD_VOICEMAIL ANSWER_PHONE_CALLS BLUETOOTH_ADVERTISE BLUETOOTH_CONNECT BLUETOOTH_SCAN BODY_SENSORS
BODY_SENSORS_BACKGROUND CALL_PHONE CAMERA GET_ACCOUNTS NEARBY_WIFI_DEVICES POST_NOTIFICATIONS PROCESS_OUTGOING_CALLS
READ_CALENDAR READ_CALL_LOG READ_CONTACTS READ_EXTERNAL_STORAGE READ_MEDIA_AUDIO READ_MEDIA_IMAGES READ_MEDIA_VIDEO
READ_MEDIA_VISUAL_USER_SELECTED READ_PHONE_NUMBERS READ_PHONE_STATE READ_SMS RECEIVE_MMS RECEIVE_SMS RECEIVE_WAP_PUSH
RECORD_AUDIO SEND_SMS USE_SIP UWB_RANGING WRITE_CALENDAR WRITE_CALL_LOG WRITE_CONTACTS WRITE_EXTERNAL_STORAGE
""".split())
# Not "dangerous" to Android, but granted in system settings and powerful.
SPECIAL = {"SYSTEM_ALERT_WINDOW", "WRITE_SETTINGS", "REQUEST_INSTALL_PACKAGES", "MANAGE_EXTERNAL_STORAGE",
           "PACKAGE_USAGE_STATS", "SCHEDULE_EXACT_ALARM", "QUERY_ALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE",
           "BIND_DEVICE_ADMIN", "BIND_NOTIFICATION_LISTENER_SERVICE"}
ANDROID_RELEASES = {14: "4.0", 15: "4.0.3", 16: "4.1", 17: "4.2", 18: "4.3", 19: "4.4", 20: "4.4W", 21: "5.0", 22: "5.1",
                    23: "6.0", 24: "7.0", 25: "7.1", 26: "8.0", 27: "8.1", 28: "9", 29: "10", 30: "11", 31: "12",
                    32: "12L", 33: "13", 34: "14", 35: "15", 36: "16"}


def sha1(path: Path) -> str:
    digest = hashlib.sha1(usedforsecurity=False)
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def sdk(value: str | None) -> str:
    """'24 (Android 7.0)'."""
    if not value:
        return "not declared"
    release = ANDROID_RELEASES.get(int(value)) if value.isdigit() else None
    return f"{value} (Android {release})" if release else value


def describe(target: Target) -> tuple[dict[str, Any], bytes | None]:
    """Details for the app page, and the icon. Anything unreadable is left out rather than failing the upload."""
    with zipfile.ZipFile(target.path) as zf:
        reader = {"android": _android, "ios": _ios}[target.platform]
        info, icon = reader(zf, target.path)
        info["files"] = len(zf.infolist())
    info.update(platform=target.platform, app_id=target.app_id, version=info.get("version") or target.version,
                sha256=target.sha256, sha1=sha1(target.path), md5=target.md5, size_bytes=target.size_bytes)
    return info, icon


# -- Android ------------------------------------------------------------------------------------------


def _reference(value: str | None) -> int | None:
    match = re.fullmatch(r"@0x([0-9a-f]{8})", value or "")
    return int(match.group(1), 16) if match else None


def _component(element: axml.ET.Element, package: str, target_sdk: int, kind: str) -> dict[str, Any]:
    name = element.get(A + "name", "?")
    exported = element.get(A + "exported")
    if exported is None:
        implicit = target_sdk < 17 if kind == "provider" else (
            target_sdk < 31 and element.find("intent-filter") is not None)
    else:
        implicit = exported == "true"
    links = [f"{d.get(A + 'scheme')}://{d.get(A + 'host', '')}" for d in element.iter("data") if d.get(A + "scheme")]
    return {"name": package + name if name.startswith(".") else name, "exported": implicit,
            "permission": element.get(A + "permission", ""), "links": sorted(set(links))[:50]}


def _android(zf: zipfile.ZipFile, path: Path) -> tuple[dict[str, Any], bytes | None]:
    root = archive.manifest(zf)
    package = root.get("package", "")
    names = zf.namelist()
    app = root.find("application")
    if app is None:
        app = axml.ET.Element("application")
    uses = root.find("uses-sdk")
    levels = {k: uses.get(A + k) if uses is not None else None for k in ("minSdkVersion", "targetSdkVersion")}
    target_sdk = next((int(v) for v in (levels["targetSdkVersion"], levels["minSdkVersion"]) if v and v.isdigit()), 1)

    try:
        table = Resources(archive.read_member(zf, "resources.arsc", ARSC_LIMIT))
    except (KeyError, ValueError, zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError):
        table = None

    def text(value: str | None) -> str:
        ref = _reference(value)
        return (table.text(ref) if table else "") if ref else value or ""

    components = {kind: [_component(e, package, target_sdk, kind) for e in app.findall(kind)][:LIST_LIMIT]
                  for kind in COMPONENTS}
    launcher = next((e for kind in ("activity", "activity-alias") for e in app.findall(kind) if any(
        c.get(A + "name") == "android.intent.category.LAUNCHER" for c in e.iter("category"))), None)
    permissions = []
    for name in dict.fromkeys(e.get(A + "name", "") for tag in ("uses-permission", "uses-permission-sdk-23")
                              for e in root.findall(tag)):
        prefix, _, short = name.rpartition(".")
        standard = prefix in ("android.permission", "com.android.voicemail.permission")
        level = ("dangerous" if short in DANGEROUS else "special" if short in SPECIAL else "normal") if standard else "custom"
        permissions.append({"name": name, "level": level})
    order = ("dangerous", "special", "custom", "normal")
    permissions.sort(key=lambda p: (order.index(p["level"]), p["name"]))

    info = {
        "name": text(app.get(A + "label")) or package,
        "version": text(root.get(A + "versionName")), "build": root.get(A + "versionCode", ""),
        "min_os": sdk(levels["minSdkVersion"]), "target_os": sdk(levels["targetSdkVersion"]),
        "main": _component(launcher, package, target_sdk, "activity")["name"] if launcher is not None else "",
        "permissions": permissions, "components": components,
        "abis": sorted({n.split("/")[1] for n in names if re.fullmatch(r"lib/[^/]+/[^/]+\.so", n)}),
        "libraries": sorted({n.rsplit("/", 1)[1] for n in names if re.fullmatch(r"lib/[^/]+/[^/]+\.so", n)})[:LIST_LIMIT],
        "dex_files": sum(bool(re.fullmatch(r"classes\d*\.dex", n)) for n in names),
        "signing": _android_signing(zf, path),
    }
    ref = _reference(app.get(A + "icon"))
    return info, _first_image(zf, table.images(ref) if table and ref else [])


def _first_image(zf: zipfile.ZipFile, names: list[str]) -> bytes | None:
    for name in names:
        try:
            data = standard_png(archive.read_member(zf, name, ICON_LIMIT))
        except (KeyError, ValueError, zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError):
            continue
        if image_type(data):
            return data
    return None


def image_type(data: bytes) -> str | None:
    """Only picture formats that cannot carry a script."""
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _android_signing(zf: zipfile.ZipFile, path: Path) -> dict[str, Any]:
    pairs = signing_block(path)
    schemes = [name for key, name in SCHEMES.items() if key in pairs]
    v1 = [n for n in zf.namelist() if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", n, re.I)]
    if v1:
        schemes.insert(0, "v1")
    certificates = [c for key in SCHEMES if key in pairs for c in _block_certificates(pairs[key])]
    if not certificates:
        certificates = [c for name in v1 for c in _pkcs7_certificates(archive.read_member(zf, name, 1 << 20))]
    unique = list(dict.fromkeys(certificates))
    return {"schemes": schemes, "certificates": [certificate(c) for c in unique[:10]]}


def _parts(data: bytes) -> list[bytes]:
    """Split a sequence in which every item is preceded by its length."""
    out, pos = [], 0
    while pos + 4 <= len(data):
        size = int.from_bytes(data[pos : pos + 4], "little")
        if pos + 4 + size > len(data):
            break
        out.append(data[pos + 4 : pos + 4 + size])
        pos += 4 + size
    return out


def _block_certificates(block: bytes) -> list[bytes]:
    """The signing certificate of each signer in a v2 or v3 signature block."""
    out = []
    for signers in _parts(block)[:1]:
        for signer in _parts(signers):
            signed = _parts(signer)[:1]
            fields = _parts(signed[0]) if signed else []
            if len(fields) > 1 and (chain := _parts(fields[1])):
                out.append(chain[0])
    return out


def _pkcs7_certificates(data: bytes) -> list[bytes]:
    try:
        from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

        return [c.public_bytes(Encoding.DER) for c in pkcs7.load_der_pkcs7_certificates(data)]
    except Exception:  # odd signatures are common in the wild; the page just shows less
        return []


def certificate(der: bytes) -> dict[str, str]:
    out = {"sha256": hashlib.sha256(der).hexdigest(), "sha1": hashlib.sha1(der, usedforsecurity=False).hexdigest()}
    try:
        from cryptography import x509

        cert = x509.load_der_x509_certificate(der)
        key = cert.public_key()
        algorithm = cert.signature_hash_algorithm
        out.update(
            subject=cert.subject.rfc4514_string(), issuer=cert.issuer.rfc4514_string(), serial=f"{cert.serial_number:x}",
            valid_from=cert.not_valid_before_utc.date().isoformat(), valid_to=cert.not_valid_after_utc.date().isoformat(),
            key=f"{type(key).__name__.strip('_').replace('PublicKey', '')} {getattr(key, 'key_size', '')}".strip(),
            signature=algorithm.name if algorithm else "")
    except Exception as exc:  # keep the fingerprints even when the certificate itself is malformed
        out["error"] = f"certificate could not be read: {exc}"[:200]
    return out


# -- iOS ----------------------------------------------------------------------------------------------


def _ios(zf: zipfile.ZipFile, _path: Path) -> tuple[dict[str, Any], bytes | None]:
    base = archive.app_dir(zf)
    plist = archive.load_plist(archive.read_member(zf, base + "Info.plist"))
    names = zf.namelist()

    def items(value: Any) -> list:
        return value if isinstance(value, list) else []

    profile_name = base + "embedded.mobileprovision"
    profile = provisioning_profile(archive.read_member(zf, profile_name)) if profile_name in names else {}
    entitlements = profile.get("Entitlements") if isinstance(profile.get("Entitlements"), dict) else {}
    schemes = [str(s) for t in items(plist.get("CFBundleURLTypes")) if isinstance(t, dict)
               for s in items(t.get("CFBundleURLSchemes"))]
    families = {1: "iPhone", 2: "iPad", 3: "Apple TV", 4: "Apple Watch", 7: "Vision Pro"}
    frameworks = {m.group(1) for n in names if (m := re.match(re.escape(base) + r"Frameworks/([^/]+\.(?:framework|dylib))", n))}
    info = {
        "name": str(plist.get("CFBundleDisplayName") or plist.get("CFBundleName") or PurePosixPath(base).stem),
        "version": str(plist.get("CFBundleShortVersionString", "")), "build": str(plist.get("CFBundleVersion", "")),
        "min_os": f"iOS {plist['MinimumOSVersion']}" if plist.get("MinimumOSVersion") else "not declared",
        "target_os": str(plist.get("DTSDKName", "")), "main": str(plist.get("CFBundleExecutable", "")),
        "devices": [families.get(d, str(d)) for d in items(plist.get("UIDeviceFamily")) if isinstance(d, (int, str))],
        "permissions": sorted(({"name": k, "level": "dangerous", "reason": str(v)} for k, v in plist.items()
                               if k.startswith("NS") and k.endswith("UsageDescription")), key=lambda p: p["name"]),
        "url_schemes": schemes[:LIST_LIMIT], "queried_schemes": [str(s) for s in items(plist.get("LSApplicationQueriesSchemes"))][:LIST_LIMIT],
        "libraries": sorted(frameworks)[:LIST_LIMIT],
        "signing": {
            "profile": str(profile.get("Name", "")), "team": str(profile.get("TeamName", "")),
            "valid_from": str(profile.get("CreationDate", "")), "valid_to": str(profile.get("ExpirationDate", "")),
            "entitlements": sorted(map(str, entitlements)),
            "certificates": [certificate(c) for c in items(profile.get("DeveloperCertificates")) if isinstance(c, bytes)][:10],
        },
    }
    icons = [i for i in zf.infolist() if i.filename.startswith(base) and "/" not in i.filename[len(base):]
             and i.filename.endswith(".png") and "icon" in i.filename.lower()]
    icons.sort(key=lambda i: -i.file_size)
    return info, _first_image(zf, [i.filename for i in icons[:10]])
