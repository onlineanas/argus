"""Which protections an app has, which it lacks, and which cannot be told from the file.

Most findings say that something is wrong. This lists what was checked and passed as well, so that a report without a
finding about pinning, for example, can be told apart from one that never looked.
"""

from __future__ import annotations

import json
import re
import struct
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .. import archive
from ..model import Finding, PhaseResult, PhaseSkipped, RunConfig, Target
from ..tools.base import Tool
from ..tools.common import is_library, locations, own_code
from .misconfig import check_android, check_ios, network_security_configs
from .secrets import dex_strings

PRESENT, MISSING, UNKNOWN = "present", "missing", "unknown"
BINARY_LIMIT = 300 << 20
SOURCE_LIMIT = 2 << 20
GUESS = "This is judged from the file alone, so confirm it on a device."


@dataclass
class Protection:
    id: str
    name: str
    state: str
    detail: str = ""


def state(good: bool | None) -> str:
    return UNKNOWN if good is None else PRESENT if good else MISSING


# -- DEX: were the names shortened? -------------------------------------------------------------------


def _uleb(data: bytes, pos: int) -> tuple[int, int]:
    value = shift = 0
    while True:
        byte = data[pos]
        value |= (byte & 0x7F) << shift
        pos, shift = pos + 1, shift + 7
        if not byte & 0x80:
            return value, pos
        if shift > 35:
            raise ValueError("bad number")


def dex_classes(data: bytes) -> list[str]:
    """Names of the classes a DEX file defines, such as com/example/Main."""
    try:
        strings, string_at, types, type_at = struct.unpack_from("<IIII", data, 0x38)
        classes, class_at = struct.unpack_from("<II", data, 0x60)
        out = []
        for i in range(min(classes, 0x10000)):
            kind = struct.unpack_from("<I", data, class_at + 32 * i)[0]
            if kind >= types:
                continue
            index = struct.unpack_from("<I", data, type_at + 4 * kind)[0]
            if index >= strings:
                continue
            _size, start = _uleb(data, struct.unpack_from("<I", data, string_at + 4 * index)[0])
            name = data[start : data.index(b"\0", start)].decode("utf-8", "replace")
            out.append(name.removeprefix("L").removesuffix(";"))
        return out
    except (struct.error, IndexError, ValueError):
        return []


_GENERATED = re.compile(r"(^|/)(R|BuildConfig|Manifest|BR)(\$\w+)?$")


def _short(name: str) -> bool:
    """Whether the last part is a name only a tool would give, such as a, b0 or aB. Inner classes follow their outer one."""
    last = name.rpartition("/")[2].split("$")[0]
    return len(last) <= 2 or bool(re.fullmatch(r"[a-z]{3}\d?", last) and name.count("/") <= 1)


def renamed(classes: Iterable[str], app_id: str) -> tuple[int, int]:
    """How many of the app's own classes have a shortened name, and how many there are.

    A class an obfuscator also moved to another package has only short parts in its path, so those count as well.
    """
    names = [c for c in classes if not is_library(c) and not _GENERATED.search(c) and "$" not in c.rpartition("/")[2]]
    parts = app_id.split(".")
    own: list[str] = []
    for depth in (len(parts), 2):
        prefix = "/".join(parts[:depth]) + "/"
        own = [c for c in names if c.startswith(prefix)]
        if len(own) >= 5:
            break
    else:
        own = names
    moved = [c for c in names if all(len(p) <= 3 for p in c.split("/"))]
    chosen = {*own, *moved}
    return sum(_short(c) for c in chosen), len(chosen)


def r8_marker(strings: bytes) -> dict[str, Any]:
    """What R8 or D8 wrote about itself. D8 only converts; R8 also shortens names when it is told to."""
    for match in re.finditer(rb"~~(R8|D8)(\{[^\n]{0,600}\})", strings):
        try:
            value = json.loads(match.group(2))
        except ValueError:
            continue
        if match.group(1) == b"R8":
            return {"tool": "R8", **value}
    return {}


# -- Mach-O -------------------------------------------------------------------------------------------


@dataclass
class MachO:
    pie: bool = False
    encrypted: bool = False
    local_symbols: int = 0
    imports: frozenset[str] = frozenset()


def _slice(data: bytes) -> bytes:
    """The arm64 part of a universal file, or its first part."""
    if data[:4] != b"\xca\xfe\xba\xbe":
        return data
    count = struct.unpack_from(">I", data, 4)[0]
    parts = [struct.unpack_from(">IIIII", data, 8 + 20 * i) for i in range(min(count, 16))]
    cpu, _sub, offset, size, _align = next((p for p in parts if p[0] == 0x0100000C), parts[0])
    return data[offset : offset + size]


def mach_o(data: bytes) -> MachO | None:
    """The few header facts the checks need."""
    try:
        data = _slice(data)
        magic = struct.unpack_from("<I", data, 0)[0]
        if magic not in (0xFEEDFACF, 0xFEEDFACE):
            return None
        wide = magic == 0xFEEDFACF
        commands, _size, flags = struct.unpack_from("<III", data, 16)
        out, pos, table = MachO(pie=bool(flags & 0x200000)), 32 if wide else 28, None
        for _ in range(min(commands, 1000)):
            command, size = struct.unpack_from("<II", data, pos)
            if size < 8:
                break
            if command in (0x21, 0x2C):
                out.encrypted = struct.unpack_from("<I", data, pos + 16)[0] != 0
            elif command == 0x02:
                table = struct.unpack_from("<IIII", data, pos + 8)
            pos += size
        if table:
            at, count, text, length = table
            step, names = 16 if wide else 12, set()
            for i in range(min(count, 2_000_000)):
                index, kind = struct.unpack_from("<IB", data, at + step * i)
                if kind & 0xE0:  # a debugging entry
                    out.local_symbols += 1
                elif kind & 0x0E == 0:
                    end = data.find(b"\0", text + index, text + length)
                    names.add(data[text + index : end].decode("ascii", "replace"))
                elif not kind & 0x01:
                    out.local_symbols += 1
            out.imports = frozenset(names)
        return out
    except (struct.error, IndexError):
        return None


# -- the checks ---------------------------------------------------------------------------------------

_ROOT = rb"/system/(?:x?bin|app|sd/xbin)/(?:\.ext/)?(?:su|Superuser)|com\.topjohnwu\.magisk|eu\.chainfire\.supersu|RootBeer|test-keys|/su/bin"
_JAILBREAK = rb"/Applications/(?:Cydia|Sileo|Zebra)\.app|cydia://|sileo://|/Library/MobileSubstrate|/private/var/lib/apt|/usr/sbin/sshd"
_SOURCE = {
    "screenshots": re.compile(rb"FLAG_SECURE|(?:addFlags|setFlags)\(8192\b|setRecentsScreenshotEnabled\(false"),
    "tapjacking": re.compile(rb"setFilterTouchesWhenObscured\(true|onFilterTouchEventForSecurity|setHideOverlayWindows\(true"),
    "root": re.compile(_ROOT),
    "pinning": re.compile(rb"CertificatePinner\.Builder|\"sha(?:1|256)/[A-Za-z0-9+/]{27,43}=|TrustKit\.|X509TrustManagerExtensions"),
}


def in_source(root: Path) -> dict[str, list[str]]:
    """Where the app's own Java source uses each protection."""
    hits: dict[str, list[str]] = {name: [] for name in _SOURCE}

    def files() -> Iterator[Path]:
        for top in own_code(root):
            yield from sorted(top.rglob("*.java")) if top.is_dir() else [top]

    for path in files():
        if path.is_symlink() or path.stat().st_size > SOURCE_LIMIT:
            continue
        data = path.read_bytes()
        for name, pattern in _SOURCE.items():
            if match := pattern.search(data):
                hits[name].append(f"{path.relative_to(root)}:{data.count(chr(10).encode(), 0, match.start()) + 1}")
    return hits


def android(target: Target, source: Path | None) -> tuple[list[Protection], dict[str, str]]:
    problems = {f.id: f for f in check_android(target.path)}
    classes: list[str] = []
    strings = b""
    with zipfile.ZipFile(target.path) as zf:
        pins = any(True for _n, root in network_security_configs(zf) for _p in root.iter("pin-set"))
        for name in zf.namelist():
            if re.fullmatch(r"classes\d*\.dex", name):
                data = archive.read_member(zf, name, BINARY_LIMIT)
                classes += dex_classes(data)
                strings += dex_strings(data) + b"\n"
    found = in_source(source) if source else None

    def setting(id_: str, name: str, *checks: str, good: str = "") -> Protection:
        bad = next((problems[c] for c in checks if c in problems), None)
        return Protection(id_, name, MISSING if bad else PRESENT, bad.evidence if bad else good)

    def code(id_: str, name: str, absent: str) -> Protection:
        if found is None:
            return Protection(id_, name, UNKNOWN, "The Java source was not available")
        return Protection(id_, name, state(bool(found[id_])), locations(found[id_], 3) or absent)

    pinning = Protection("pinning", "Certificate pinning", PRESENT, "Set in the network security configuration") if pins else code(
        "pinning", "Certificate pinning", "No pins in the configuration or the app's own code")
    short, total = renamed(classes, target.app_id)
    share = 100 * short // total if total else 0
    marker = r8_marker(strings)
    if total < 10:
        names = Protection("obfuscation", "Obfuscated names (ProGuard, R8)", UNKNOWN, "Too few classes to tell")
    else:
        names = Protection("obfuscation", "Obfuscated names (ProGuard, R8)", state(share >= 25),
                           f"{short} of {total} classes of the app have shortened names ({share}%)")
    facts = {"Shortened names": f"{share}% of the app's own classes"} if total >= 10 else {}
    if marker:
        facts["Built with"] = f"R8 {marker.get('version', '')}".strip()
    return [
        pinning,
        setting("https", "Encrypted traffic only", "CHECK_CLEARTEXT", "CHECK_NSC_CLEARTEXT", good="HTTP is not allowed"),
        setting("user-ca", "Certificates added by the user are not trusted", "CHECK_NSC_USER_CA"),
        code("screenshots", "Screenshots blocked", "FLAG_SECURE is not set in the app's own code"),
        code("root", "Root detection", "No known check in the app's own code"),
        code("tapjacking", "Protection against overlays", "Touches through other windows are not filtered"),
        names,
        setting("debugging", "Debugging turned off", "CHECK_DEBUGGABLE"),
        setting("backup", "Backups turned off", "CHECK_ALLOW_BACKUP"),
    ], facts


def ios(target: Target) -> tuple[list[Protection], dict[str, str]]:
    problems = {f.id: f for f in check_ios(target.path)}
    with zipfile.ZipFile(target.path) as zf:
        base = archive.app_dir(zf)
        info = archive.load_plist(archive.read_member(zf, base + "Info.plist"))
        name = str(info.get("CFBundleExecutable") or Path(base).stem)
        try:
            program = archive.read_member(zf, base + name, BINARY_LIMIT)
        except KeyError:
            program = b""
        # Apps keep part of their own code in frameworks, so those are searched too.
        programs = [archive.read_member(zf, n, BINARY_LIMIT) for n in zf.namelist()
                    if (m := re.search(r"/([^/]+)\.framework/([^/]+)$", n)) and m.group(1) == m.group(2)]
        trustkit = any("/TrustKit.framework/" in n for n in zf.namelist())
        bundled = [n for n in zf.namelist() if re.search(r"\.(?:cer|der|crt)$", n, re.I)]
    header = mach_o(program)
    # The text of an encrypted program cannot be searched, so nothing may be concluded from what is not in it.
    readable = header is not None and not header.encrypted

    def text(pattern: bytes) -> str:
        match = next(filter(None, (re.search(pattern, p) for p in (program, *programs))), None) if readable else None
        return match.group(0).decode("ascii", "replace") if match else ""

    def code(id_: str, label: str, hit: str, absent: str) -> Protection:
        if hit:
            return Protection(id_, label, PRESENT, hit)
        return Protection(id_, label, MISSING if readable else UNKNOWN, absent if readable else "The program is encrypted or unreadable")

    def built(id_: str, label: str, good: bool | None, yes: str, no: str) -> Protection:
        if header is None or good is None:
            return Protection(id_, label, UNKNOWN, "The program could not be read")
        return Protection(id_, label, state(good), yes if good else no)

    ats = info.get("NSAppTransportSecurity")
    pins = "NSPinnedDomains in Info.plist" if isinstance(ats, dict) and ats.get("NSPinnedDomains") else ""
    if not pins and trustkit:
        pins = "Uses TrustKit"
    pins = pins or text(rb"TSKPinnedDomains|kTSKPublicKeyHashes")
    imports = header.imports if header else frozenset()
    if not pins and bundled and {"_SecTrustEvaluate", "_SecTrustEvaluateWithError", "_SecCertificateCopyData"} & imports:
        pins = f"Compares server certificates with {Path(bundled[0]).name}"
    pinning = code("pinning", "Certificate pinning", pins, "No pins in Info.plist and no known pinning code")
    if pinning.state == MISSING and (library := text(rb"PinnedCertificatesTrustEvaluator|ServerTrustPolicyManager|AFSecurityPolicy")):
        pinning = Protection("pinning", "Certificate pinning", UNKNOWN, f"A network library that can pin is included ({library}); its use cannot be seen")
    ats_problem = next((problems[c] for c in ("CHECK_ATS", "CHECK_ATS_EXCEPTION", "CHECK_ATS_PARTIAL") if c in problems), None)
    managed = any("objc_release" in n or "objc_storeStrong" in n or "swift_release" in n for n in imports)
    return [
        pinning,
        Protection("https", "App Transport Security", MISSING if ats_problem else PRESENT, ats_problem.evidence if ats_problem else "No exceptions"),
        code("screenshots", "Reaction to screenshots and recording",
             text(rb"UIApplicationUserDidTakeScreenshotNotification|UIScreenCapturedDidChangeNotification|\0isCaptured\0|ignoreSnapshotOnNextApplicationLaunch"),
             "The app does not look for screenshots or screen recording"),
        code("jailbreak", "Jailbreak detection", text(_JAILBREAK), "No known check in the program"),
        built("pie", "Random memory layout (PIE, ASLR)", header and header.pie, "The PIE flag is set", "The PIE flag is missing"),
        built("canary", "Stack canaries", header and "___stack_chk_guard" in imports or header and "___stack_chk_fail" in imports,
              "Built with stack protection", "___stack_chk_fail is not imported"),
        built("arc", "Automatic Reference Counting (ARC)", header and managed, "Memory is managed by the compiler", "objc_release is not imported"),
        built("encryption", "Encrypted program (FairPlay)", header and header.encrypted, "As delivered by the App Store",
              "Normal for a test build; the App Store encrypts what it delivers"),
        built("symbols", "Debug symbols removed", header and header.local_symbols < 50, "No private names left",
              f"{header.local_symbols if header else 0} private names are left in the program"),
        Protection("debugging", "Debugging turned off", MISSING if "CHECK_GET_TASK_ALLOW" in problems else PRESENT,
                   "get-task-allow = true" if "CHECK_GET_TASK_ALLOW" in problems else ""),
    ], {}


# Only what no other phase reports, so that nothing is listed twice.
_FINDINGS = {
    ("android", "obfuscation"): ("The app's code is not obfuscated", "low", "MASVS-RESILIENCE-3", "CWE-656",
                                 "Class names are readable, which makes the code easy to study and copy.",
                                 "Turn on R8 with minifyEnabled true for release builds."),
    ("ios", "pinning"): ("No certificate pinning found", "low", "MASVS-NETWORK-2", "CWE-295",
                         "Whoever can add a trusted certificate to the phone can read the app's traffic.",
                         "Pin the keys of your servers with NSPinnedDomains, if the app handles sensitive data."),
    ("ios", "screenshots"): ("Screenshots and screen recording are not noticed", "low", "MASVS-PLATFORM-3", "CWE-200",
                             "Sensitive screens can end up in recordings, and in the picture iOS keeps for the app switcher.",
                             "Cover sensitive views when the app leaves the foreground and while the screen is captured."),
    ("ios", "jailbreak"): ("No jailbreak detection found", "info", "MASVS-RESILIENCE-1", "",
                           "The app does not notice when it runs on a jailbroken device.", "Add a check if the app's risk calls for one."),
}


class Protections(Tool):
    id = "protections"
    name = "Protection check"
    platforms = ("android", "ios")
    tier = "builtin"
    license = "MIT"
    summary = "Pinning, screenshots, root and jailbreak detection, obfuscation, ASLR, ARC, encryption: present or missing"
    timeout = 180

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        source = config.artifacts.get("jadx_sources")
        try:
            if target.platform == "android":
                found, facts = android(target, Path(source) if source and Path(source).is_dir() else None)
            else:
                found, facts = ios(target)
        except (KeyError, zipfile.BadZipFile) as exc:
            raise PhaseSkipped(f"the app's files could not be read: {exc}") from exc
        findings = []
        for p in found:
            if p.state == MISSING and (text := _FINDINGS.get((target.platform, p.id))):
                title, severity, masvs, cwe, meaning, fix = text
                findings.append(Finding(f"no-{p.id}", title, severity, description=f"{meaning} {GUESS}", evidence=p.detail,
                                        masvs=masvs, cwe=cwe, recommendation=fix))
        path = config.workdir(self.id) / "protections.json"
        path.write_text(json.dumps([asdict(p) for p in found], indent=1), encoding="utf-8")
        return self.result(findings=findings, facts=facts, artifacts={"protections": str(path)})


def load(phases: Iterable[PhaseResult]) -> list[dict[str, str]]:
    """The table this phase wrote, for the reports."""
    for phase in phases:
        if path := phase.artifacts.get("protections"):
            try:
                return json.loads(Path(path).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return []
    return []
