"""Built-in check 1: insecure settings in AndroidManifest.xml, Info.plist and the provisioning profile."""

from __future__ import annotations

import plistlib
import zipfile
from xml.etree import ElementTree as ET

from .. import archive, axml
from ..model import Finding, PhaseResult, RunConfig, Target
from ..tools.base import Tool

A = axml.ANDROID
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")


def _int(value: str | None) -> int | None:
    try:
        return int(value, 0) if value else None
    except ValueError:
        return None


def network_security_configs(zf: zipfile.ZipFile) -> list[tuple[str, ET.Element]]:
    """Find the config by its root element, since resource names are often obfuscated."""
    found = []
    for name in zf.namelist():
        if not (name.startswith("res/") and name.endswith(".xml")) and not name.startswith("r/"):
            continue
        try:
            data = archive.read_member(zf, name, 1 << 20)
            if b"network-security-config" not in data and "network-security-config".encode("utf-16-le") not in data:
                continue
            root = axml.parse(data)
        except (axml.AxmlError, zipfile.BadZipFile, RuntimeError, NotImplementedError):
            continue
        if root.tag == "network-security-config":
            found.append((name, root))
    return found


def _is_launcher(component: ET.Element) -> bool:
    return any(
        c.get(A + "name") == "android.intent.category.LAUNCHER"
        for f in component.iter("intent-filter") for c in f.iter("category")
    )


def exported_unguarded(app: ET.Element, target_sdk: int) -> dict[str, list[str]]:
    """Names of components any other app can reach, by component type."""
    out: dict[str, list[str]] = {}
    for kind in COMPONENTS:
        for comp in app.findall(kind):
            exported = comp.get(A + "exported")
            if exported is None:
                # Before Android 12 an intent filter exported a component; before 4.2 providers always were.
                implicit = target_sdk < 17 if kind == "provider" else (
                    target_sdk < 31 and comp.find("intent-filter") is not None)
            else:
                implicit = exported == "true"
            guarded = comp.get(A + "permission") or app.get(A + "permission")
            if kind == "provider":
                guarded = guarded or (comp.get(A + "readPermission") and comp.get(A + "writePermission"))
            if implicit and not guarded and not _is_launcher(comp):
                out.setdefault(kind, []).append(comp.get(A + "name", "?"))
    return out


def check_android(path, min_sdk_wanted: int = 24) -> list[Finding]:
    findings: list[Finding] = []
    where = "AndroidManifest.xml"

    def add(id_, title, severity, evidence, masvs, cwe, fix, location=where, description=""):
        findings.append(Finding(id_, title, severity, evidence=evidence, masvs=masvs, cwe=cwe,
                                recommendation=fix, location=location, description=description))

    with zipfile.ZipFile(path) as zf:
        root = archive.manifest(zf)
        configs = network_security_configs(zf)
    app = root.find("application")
    if app is None:
        app = ET.Element("application")
    uses = root.find("uses-sdk")
    min_sdk = _int(uses.get(A + "minSdkVersion")) if uses is not None else None
    # An absent targetSdkVersion defaults to minSdkVersion, which itself defaults to 1.
    target_sdk = (_int(uses.get(A + "targetSdkVersion")) if uses is not None else None) or min_sdk or 1

    if min_sdk is None:
        add("CHECK_MIN_SDK", "minSdkVersion is not declared", "medium",
            "no android:minSdkVersion in uses-sdk; Android assumes 1", "MASVS-CODE-1", "CWE-1104",
            f"Declare minSdkVersion {min_sdk_wanted} or higher.")
    elif min_sdk < min_sdk_wanted:
        add("CHECK_MIN_SDK", f"App installs on outdated Android versions (minSdkVersion {min_sdk})",
            "high" if min_sdk < 21 else "medium", f'android:minSdkVersion="{min_sdk}"', "MASVS-CODE-1",
            "CWE-1104", f"Raise minSdkVersion to {min_sdk_wanted} or higher.")

    if app.get(A + "debuggable") == "true":
        add("CHECK_DEBUGGABLE", "App is debuggable", "critical", 'android:debuggable="true"',
            "MASVS-RESILIENCE-2", "CWE-489", "Remove android:debuggable from release builds.",
            description="Anyone with USB access can attach a debugger and read the app's private data.")
    if app.get(A + "testOnly") == "true":
        add("CHECK_TEST_ONLY", "Test-only build", "medium", 'android:testOnly="true"', "MASVS-CODE-2", "CWE-489",
            "Ship a release build.")

    backup = app.get(A + "allowBackup")
    if backup != "false":
        add("CHECK_ALLOW_BACKUP", "App data can be backed up", "medium",
            f'android:allowBackup="{backup}"' if backup else "android:allowBackup is not set; it defaults to true",
            "MASVS-STORAGE-2", "CWE-530",
            'Set android:allowBackup="false", or exclude sensitive files with dataExtractionRules.')

    cleartext = app.get(A + "usesCleartextTraffic")
    base_flags = [c.get("cleartextTrafficPermitted") for _n, r in configs for c in r.findall("base-config")]
    if cleartext == "true" and "false" not in base_flags:
        add("CHECK_CLEARTEXT", "Unencrypted HTTP traffic is allowed", "high",
            'android:usesCleartextTraffic="true"', "MASVS-NETWORK-1", "CWE-319",
            'Set android:usesCleartextTraffic="false" and use HTTPS everywhere.')
    elif cleartext is None and target_sdk < 28 and not configs:
        add("CHECK_CLEARTEXT", "Unencrypted HTTP traffic is allowed by default", "high",
            f"targetSdkVersion {target_sdk} is below 28 and neither usesCleartextTraffic nor a "
            "Network Security Config is set", "MASVS-NETWORK-1", "CWE-319",
            "Target API 28 or higher, or set usesCleartextTraffic to false.")

    for name, config in configs:
        for section in config.iter():
            if section.tag in ("base-config", "domain-config") and section.get("cleartextTrafficPermitted") == "true":
                domains = [d.text or "" for d in section.findall("domain")]
                add("CHECK_NSC_CLEARTEXT", "Network Security Config permits cleartext traffic",
                    "high" if section.tag == "base-config" else "medium",
                    f"{section.tag} cleartextTrafficPermitted=true {', '.join(domains)}".strip(),
                    "MASVS-NETWORK-1", "CWE-319", "Remove cleartextTrafficPermitted=true.", location=name)
            if section.tag in ("base-config", "domain-config") and any(
                c.get("src") == "user" for a in section.findall("trust-anchors") for c in a.findall("certificates")
            ):
                add("CHECK_NSC_USER_CA", "App trusts certificates installed by the user", "high",
                    f'{section.tag}: <certificates src="user"/>', "MASVS-NETWORK-1", "CWE-295",
                    "Trust user certificates only inside debug-overrides.", location=name)

    for kind, names in exported_unguarded(app, target_sdk).items():
        plural = {"activity": "activities", "activity-alias": "activity aliases"}.get(kind, kind + "s")
        add("CHECK_EXPORTED", f"Exported {plural} without a permission ({len(names)})", "high",
            ", ".join(names), "MASVS-PLATFORM-1", "CWE-926",
            'Set android:exported="false", or require a signature-level permission.',
            description="Any app on the device can start or call these components.")

    unresolved = [k.replace(A, "") for k in (A + "debuggable", A + "allowBackup", A + "usesCleartextTraffic")
                  if (app.get(k) or "").startswith("@")]
    if unresolved:
        add("CHECK_UNRESOLVED", "Settings that point to a resource could not be evaluated", "info",
            ", ".join(unresolved), "", "", "Look these values up in the decoded resources.")
    return findings


def provisioning_profile(data: bytes) -> dict:
    """The plist inside a signed .mobileprovision, or an empty dict."""
    start, end = data.find(b"<?xml"), data.rfind(b"</plist>")
    if start < 0 or end < start:
        return {}
    try:
        value = plistlib.loads(data[start : end + 8])
        return value if isinstance(value, dict) else {}
    except Exception:  # a damaged profile is not worth failing the check for
        return {}


def check_ios(path) -> list[Finding]:
    findings: list[Finding] = []
    with zipfile.ZipFile(path) as zf:
        base = archive.app_dir(zf)
        info = archive.load_plist(archive.read_member(zf, base + "Info.plist"))
        profile_name = base + "embedded.mobileprovision"
        profile = (provisioning_profile(archive.read_member(zf, profile_name))
                   if profile_name in zf.namelist() else {})

    def add(id_, title, severity, evidence, masvs, cwe, fix, location="Info.plist", description=""):
        findings.append(Finding(id_, title, severity, evidence=evidence, masvs=masvs, cwe=cwe,
                                recommendation=fix, location=location, description=description))

    ats = info.get("NSAppTransportSecurity")
    ats = ats if isinstance(ats, dict) else {}
    if ats.get("NSAllowsArbitraryLoads") is True:
        add("CHECK_ATS", "App Transport Security is turned off", "critical", "NSAllowsArbitraryLoads = true",
            "MASVS-NETWORK-1", "CWE-319", "Remove NSAllowsArbitraryLoads and list only the exceptions you need.")
    for key in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia"):
        if ats.get(key) is True:
            add("CHECK_ATS_PARTIAL", f"ATS is relaxed: {key}", "medium", f"{key} = true", "MASVS-NETWORK-1",
                "CWE-319", f"Remove {key}.")
    domains = ats.get("NSExceptionDomains")
    for domain, rules in (domains.items() if isinstance(domains, dict) else ()):
        if not isinstance(rules, dict):
            continue
        weak = [k for k in ("NSExceptionAllowsInsecureHTTPLoads", "NSThirdPartyExceptionAllowsInsecureHTTPLoads")
                if rules.get(k) is True]
        if rules.get("NSExceptionMinimumTLSVersion") in ("TLSv1.0", "TLSv1.1"):
            weak.append(f"NSExceptionMinimumTLSVersion {rules['NSExceptionMinimumTLSVersion']}")
        if weak:
            add("CHECK_ATS_EXCEPTION", f"ATS exception for {domain}", "medium", ", ".join(weak), "MASVS-NETWORK-1",
                "CWE-319", "Serve this domain over TLS 1.2 or later and remove the exception.")
    if info.get("UIFileSharingEnabled") is True:
        add("CHECK_FILE_SHARING", "The app's Documents folder is shared", "medium", "UIFileSharingEnabled = true",
            "MASVS-STORAGE-1", "CWE-552", "Turn file sharing off, or keep sensitive files out of Documents.")
    types = info.get("CFBundleURLTypes")
    schemes = [str(s) for t in (types if isinstance(types, list) else []) if isinstance(t, dict)
               for s in (t.get("CFBundleURLSchemes") or [])]
    if types:
        add("CHECK_URL_SCHEMES", "Custom URL schemes are registered", "low", ", ".join(schemes) or "CFBundleURLTypes",
            "MASVS-PLATFORM-1", "CWE-939", "Validate everything received through these URLs; prefer universal links.")
    if info.get("get-task-allow") is True or (profile.get("Entitlements") or {}).get("get-task-allow") is True:
        add("CHECK_GET_TASK_ALLOW", "App is debuggable (get-task-allow)", "critical", "get-task-allow = true",
            "MASVS-RESILIENCE-2", "CWE-489", "Sign the release with a distribution profile.",
            location="embedded.mobileprovision",
            description="Other processes can attach to the app and read its memory.")
    return findings


class Misconfig(Tool):
    id = "misconfig"
    name = "Misconfiguration check"
    platforms = ("android", "ios")
    tier = "builtin"
    license = "MIT"
    summary = "SDK level, debuggable, backup, cleartext traffic, exported components, ATS, file sharing"
    timeout = 60

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        if target.platform == "android":
            return self.result(findings=check_android(target.path, config.min_sdk))
        return self.result(findings=check_ios(target.path))
