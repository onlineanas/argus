"""How the app is signed: APK signature schemes, debug certificates and iOS provisioning profiles."""

from __future__ import annotations

import datetime as dt
import re
import struct
import zipfile
from pathlib import Path

from .. import archive
from ..model import Finding, PhaseResult, RunConfig, Target
from ..tools.base import Tool
from .misconfig import provisioning_profile

SCHEMES = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
MAGIC = b"APK Sig Block 42"


def signing_block(path: Path) -> dict[int, bytes]:
    """The id/value pairs stored between the ZIP entries and the central directory."""
    with path.open("rb") as fh:
        size = fh.seek(0, 2)
        tail_start = max(0, size - 65557)
        fh.seek(tail_start)
        tail = fh.read()
        end = tail.rfind(b"PK\x05\x06")
        if end < 0:
            return {}
        directory = struct.unpack_from("<I", tail, end + 16)[0]
        if directory < 32:
            return {}
        fh.seek(directory - 24)
        length, magic = struct.unpack("<Q16s", fh.read(24))
        if magic != MAGIC or length < 24 or length + 8 > directory:
            return {}
        fh.seek(directory - length)
        block = fh.read(length - 24)
    pairs, pos = {}, 0
    while pos + 12 <= len(block):
        size, key = struct.unpack_from("<QI", block, pos)
        if size < 4 or pos + 8 + size > len(block):
            break
        pairs[key] = block[pos + 12 : pos + 8 + size]
        pos += 8 + size
    return pairs


def check_android(path: Path) -> tuple[list[str], list[Finding]]:
    pairs = signing_block(path)
    schemes = [name for key, name in SCHEMES.items() if key in pairs]
    blobs = [pairs[key] for key in SCHEMES if key in pairs]
    with zipfile.ZipFile(path) as zf:
        v1 = [n for n in zf.namelist() if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", n, re.I)]
        blobs += [archive.read_member(zf, n) for n in v1]
    if v1:
        schemes.insert(0, "v1")
    if Path(f"{path}.idsig").exists():
        schemes.append("v4")
    findings = []
    if not schemes:
        findings.append(Finding("CHECK_UNSIGNED", "APK is not signed", "medium", masvs="MASVS-RESILIENCE-2",
                                recommendation="Sign release builds with scheme v2 or later."))
    elif schemes == ["v1"]:
        findings.append(Finding(
            "CHECK_SIGNING_V1_ONLY", "APK is signed only with the old v1 scheme", "high", evidence="schemes: v1",
            masvs="MASVS-RESILIENCE-2", cwe="CWE-347", recommendation="Sign with v2 and v3 as well.",
            description="v1 does not cover the whole file. On Android 5.0 to 8.0 code can be added without "
                        "breaking the signature (Janus, CVE-2017-13156).",
        ))
    if any(b"Android Debug" in blob for blob in blobs):
        findings.append(Finding("CHECK_DEBUG_CERT", "Signed with the Android debug certificate", "high",
                                evidence="certificate subject contains CN=Android Debug", masvs="MASVS-RESILIENCE-2",
                                cwe="CWE-321", recommendation="Sign the release with a private release key."))
    return schemes, findings


def check_ios(path: Path, now: dt.datetime | None = None) -> tuple[dict, list[Finding]]:
    now = now or dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    with zipfile.ZipFile(path) as zf:
        base = archive.app_dir(zf)
        name = base + "embedded.mobileprovision"
        if name not in zf.namelist():
            return {"profile": "none (App Store build, or stripped)"}, []
        profile = provisioning_profile(archive.read_member(zf, name))
    if not profile:
        return {"profile": "present, but could not be read"}, []
    start, end = profile.get("CreationDate"), profile.get("ExpirationDate")
    entitlements = profile.get("Entitlements") or {}
    facts = {
        "profile": str(profile.get("Name", "")), "team": str(profile.get("TeamName", "")),
        "valid": f"{start} to {end}", "devices": len(profile.get("ProvisionedDevices") or []),
        "entitlements": ", ".join(sorted(entitlements)),
    }
    findings = []
    if isinstance(end, dt.datetime) and end < now:
        findings.append(Finding("CHECK_PROFILE_EXPIRED", "Provisioning profile has expired", "low",
                                evidence=f"expired {end}", location="embedded.mobileprovision"))
    if profile.get("ProvisionsAllDevices"):
        findings.append(Finding("CHECK_ENTERPRISE_PROFILE", "Enterprise profile: installs on any device", "medium",
                                evidence="ProvisionsAllDevices = true", location="embedded.mobileprovision",
                                recommendation="Confirm this build is meant for in-house distribution."))
    return facts, findings


class Signing(Tool):
    id = "signing"
    name = "Signing check"
    platforms = ("android", "ios")
    tier = "builtin"
    license = "MIT"
    summary = "APK signature schemes v1 to v4, debug certificate, provisioning profile dates and entitlements"
    timeout = 60

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        if target.platform == "android":
            schemes, findings = check_android(target.path)
            return self.result(findings=findings, facts={"Signature schemes": ", ".join(schemes) or "none"})
        facts, findings = check_ios(target.path)
        return self.result(findings=findings, facts={f"Signing {k}": v for k, v in facts.items()})
