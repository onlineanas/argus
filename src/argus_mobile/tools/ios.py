"""iOS apps, analyzed on Linux. Apple's own tools do not run here, so these phases use ports that do."""

from __future__ import annotations

import plistlib
import re
from pathlib import Path

from .. import proc
from ..model import Finding, PhaseResult, RunConfig, Target, ToolError
from .base import Tool
from .common import locations, unpacked
from .dynamic import DynamicTool, need_frida_server
from .static import ios_binary, log


class Ipsw(Tool):
    id = "ipsw"
    name = "ipsw"
    platforms = ("ios",)
    license = "MIT"
    url = "https://github.com/blacktop/ipsw"
    summary = "Entitlements and Objective-C headers of the executable (class-dump on Linux)"
    timeout = 300
    binaries = ("ipsw",)
    version_args = ("version",)
    latest = "github:blacktop/ipsw@v3."

    def ask(self, args: list[str], path: Path, timeout: float, config: RunConfig) -> str:
        """Universal binaries need the architecture named, single ones refuse it."""
        command = [self.binary(), *args, str(path), "--no-color"]
        text = proc.run([*command, "--arch", "arm64"], timeout, log(config, self), ok=None)
        return text if text.strip() and "⨯" not in text else proc.run(command, timeout, log(config, self), ok=None)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        clock, work = proc.Deadline(timeout), config.workdir(self.id)
        path = ios_binary(target, unpacked(target, config))
        text = self.ask(["macho", "info", "--ent"], path, clock.left, config)
        match = re.search(r"(<\?xml.*?</plist>|<dict>.*</dict>)", text, re.S)
        try:
            entitlements = plistlib.loads(self.document(match.group(1)).encode()) if match else {}
        except Exception as exc:
            raise ToolError(f"the entitlements could not be read: {exc}") from exc
        headers = self.ask(["class-dump"], path, clock.left, config)
        dump = work / "headers.txt"
        dump.write_text(headers, encoding="utf-8")
        classes = re.findall(r"^@interface (\w+)", headers, re.M)
        if not match and not classes:
            raise ToolError("it found neither entitlements nor classes in the executable")
        return self.result(findings=self.findings(entitlements, headers), artifacts={"headers": str(dump)}, facts={
            "Objective-C classes": str(len(classes)),
            "Entitlements": ", ".join(sorted(entitlements)) or "none",
            **({"Linked domains": ", ".join(map(str, d))} if (d := entitlements.get("com.apple.developer.associated-domains")) else {})})

    @staticmethod
    def document(xml: str) -> str:
        return xml if xml.startswith("<?xml") else f'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">{xml}</plist>'

    @staticmethod
    def findings(entitlements: dict, headers: str) -> list[Finding]:
        out = []
        if entitlements.get("get-task-allow") is True:
            out.append(Finding("ios-get-task-allow", "Any debugger can attach to the app", "high", evidence="get-task-allow is true",
                               masvs="MASVS-RESILIENCE-4", cwe="CWE-489", recommendation="Sign release builds with a distribution profile."))
        if any("*" in str(g) for g in entitlements.get("keychain-access-groups") or []):
            out.append(Finding("ios-keychain-wildcard", "Keychain access group is a wildcard", "medium", masvs="MASVS-STORAGE-1", cwe="CWE-732",
                               evidence=str(entitlements["keychain-access-groups"])))
        if "UIWebView" in headers:
            out.append(Finding("ios-uiwebview", "Uses UIWebView, which cannot turn JavaScript off", "low", masvs="MASVS-PLATFORM-2", cwe="CWE-477",
                               evidence="UIWebView in the class list", recommendation="Move to WKWebView."))
        checks = sorted(set(re.findall(r"\b\w*(?:jailbr|jailBr|Jailbr|JailBr)\w*", headers)))
        if checks:
            out.append(Finding("ios-jailbreak-check", "App looks for a jailbroken device", "info", evidence=locations(checks), masvs="MASVS-RESILIENCE-1"))
        return out


class Rcodesign(Tool):
    id = "rcodesign"
    name = "rcodesign"
    platforms = ("ios",)
    license = "MPL-2.0"
    url = "https://github.com/indygreg/apple-platform-rs"
    latest = "github:indygreg/apple-platform-rs@apple-codesign/"
    summary = "Who signed the app and with which hashes (codesign on Linux)"
    timeout = 120
    binaries = ("rcodesign",)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        path = ios_binary(target, unpacked(target, config))
        text = proc.run([self.binary(), "print-signature-info", str(path)], timeout, log(config, self), ok=None)
        if "path:" not in text:
            raise ToolError(f"the signature could not be read: {text.strip()[-200:] or 'no output'}")
        hashes = sorted(set(re.findall(r"^\s*digest_type: (\S+)", text, re.M)))
        signers = [s for s in re.findall(r"^\s*(?:- )?subject: '?(.+?)'?$", text, re.M) if "Apple Inc." not in s]
        findings = []
        if not hashes:
            findings.append(Finding("ios-unsigned", "Executable is not signed", "medium", location=path.name, masvs="MASVS-RESILIENCE-2", cwe="CWE-347"))
        elif not signers:
            findings.append(Finding("ios-adhoc-signature", "Signature carries no developer certificate", "low", location=path.name,
                                    masvs="MASVS-RESILIENCE-2", cwe="CWE-347", description="Normal for a copy that was signed again for testing."))
        if hashes == ["sha1"]:
            findings.append(Finding("ios-sha1-signature", "Signature uses only SHA-1", "medium", location=path.name,
                                    masvs="MASVS-RESILIENCE-2", cwe="CWE-328", recommendation="Sign with a current Xcode."))
        return self.result(findings=findings, facts={"Signer": signers[0] if signers else "none", "Signature hashes": ", ".join(hashes) or "none"})


class Bagbak(DynamicTool):
    id = "bagbak"
    name = "bagbak"
    platforms = ("ios",)
    license = "MIT"
    url = "https://github.com/ChiChou/bagbak"
    latest = "npm:bagbak"
    summary = "Copy the decrypted app from the jailbroken device, because App Store copies are encrypted"
    timeout = 900
    binaries = ("bagbak",)

    def precheck(self, target: Target, config: RunConfig) -> None:
        need_frida_server(config)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", target.app_id):
            raise ToolError("the app's bundle identifier is not valid")
        dest = config.workdir(self.id) / "decrypted.ipa"
        dest.unlink(missing_ok=True)
        proc.run([self.binary(), "-D", str(config.device), "-o", str(dest), target.app_id], timeout, log(config, self))
        if not dest.exists():
            raise ToolError("it finished without writing an IPA; is the app installed on the device?")
        return self.result(artifacts={"decrypted_ipa": str(dest)}, facts={"Decrypted copy": f"{dest} (scan it for complete static results)"})


IOS_STATIC = (Ipsw, Rcodesign)
IOS_DYNAMIC = (Bagbak,)
