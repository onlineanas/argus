"""Local static analysis tools. None of them needs a device or sends anything anywhere."""

from __future__ import annotations

import os
import re
import shutil
import zipfile
from datetime import date
from pathlib import Path
from typing import ClassVar

from .. import appfiles, archive, proc, versions
from ..model import Finding, PhaseResult, PhaseSkipped, RunConfig, Target, ToolError, ToolTimeout
from .base import Tool
from .common import fresh, is_library, json_lines, last_json, local_copy, locations, merge, own_code, read_json, sources, unpacked


def log(config: RunConfig, tool: Tool) -> Path:
    return config.run_dir / "logs" / f"{tool.id}.log"


class Apktool(Tool):
    id = "apktool"
    name = "Apktool"
    license = "Apache-2.0"
    url = "https://github.com/iBotPeaches/Apktool"
    summary = "Decode the manifest, resources and smali"
    binaries = ("apktool",)
    latest = "github:iBotPeaches/Apktool"

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        out = config.workdir(self.id) / "decoded"

        def decode(*flags: str):
            def way(limit: float) -> list[str]:
                fresh(out)
                proc.run([self.binary(), "d", "-f", *flags, "-o", str(out), str(target.path)], limit, log(config, self))
                if not (out / "AndroidManifest.xml").exists():
                    raise ToolError("no decoded manifest was written")
                return list(flags)

            return way

        def builtin(_limit: float) -> list[str]:
            fresh(out)
            archive.extract(target.path, out)
            _info, files = appfiles.load(config.run_dir)
            if "manifest" not in files:
                raise ToolError("Argus could not decode the manifest either")
            shutil.copyfile(files["manifest"], out / "AndroidManifest.xml")
            if "strings" in files:
                (out / "res" / "values").mkdir(parents=True, exist_ok=True)
                shutil.copyfile(files["strings"], out / "res" / "values" / "strings.xml")
            return ["builtin"]

        used = self.first_working(timeout, (
            ("full decode", decode()),
            ("damaged resources kept, no debug data", decode("--keep-broken-res", "--no-debug-info")),
            ("code without resources", decode("--no-res")),
            ("resources without code", decode("--no-src")),
            ("Argus's own manifest and resource reader", builtin),
        ))
        note = {"--no-res": "resources were left out", "--no-src": "smali code was left out", "builtin": "decoded by Argus, without smali code"}
        left_out = next((note[f] for f in used if f in note), "")
        return self.result(artifacts={"apktool": str(out)}, facts={"Apktool decode": left_out} if left_out else {})


class Jadx(Tool):
    id = "jadx"
    name = "JADX"
    license = "Apache-2.0"
    url = "https://github.com/skylot/jadx"
    summary = "Decompile to Java source for the scanners that follow"
    timeout = 900
    binaries = ("jadx",)
    latest = "github:skylot/jadx"

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        out = config.workdir(self.id) / "out"
        found = out / "sources"

        def decompile(*flags: str):
            def way(limit: float) -> str:
                fresh(out)
                try:
                    text = proc.run([self.binary(), "--no-res", *flags, "-d", str(out), str(target.path)], limit, log(config, self), ok=None)
                except ToolTimeout:
                    # Files are written as they are finished, and a large part of an app beats another try at all of it.
                    count = sum(1 for _ in found.rglob("*.java"))
                    if count < 50 and not ("fallback" in flags and count):
                        raise
                    self.attempts.append(f"stopped at the time limit; the {count} source files finished by then were kept")
                    return ""
                if not found.is_dir() or not any(found.rglob("*.java")):
                    raise ToolError(f"no Java source was produced: {text.strip()[-200:]}")
                return text

            return way

        output = self.first_working(timeout, (
            ("normal decompile", decompile()),
            ("simple mode, fewer threads, damaged code kept", decompile("--decompilation-mode", "simple", "--show-bad-code", "-j", "2")),
            ("fallback mode, one thread", decompile("--decompilation-mode", "fallback", "--no-debug-info", "-j", "1")),
        ))
        # JADX exits with an error when any single method fails to decompile. The rest is still good.
        errors = re.search(r"finished with errors, count: (\d+)", output)
        return self.result(artifacts={"jadx_sources": str(found)},
                           facts={"Methods JADX could not decompile": int(errors.group(1))} if errors else {})


class Apksigner(Tool):
    id = "apksigner"
    name = "apksigner"
    license = "Apache-2.0"
    url = "https://developer.android.com/tools/apksigner"
    summary = "Verify the APK signature and read its certificate"
    timeout = 120
    binaries = ("apksigner",)
    hint = "sudo apt install apksigner"

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        out = proc.run([self.binary(), "verify", "--verbose", "--print-certs", str(target.path)], timeout,
                       log(config, self), ok=(0, 1))
        findings = []
        if "DOES NOT VERIFY" in out:
            why = locations(ln.removeprefix("ERROR: ") for ln in out.splitlines() if ln.startswith("ERROR:"))
            findings.append(Finding("signature-invalid", "APK signature does not verify", "high", evidence=why,
                                    masvs="MASVS-RESILIENCE-2", cwe="CWE-347"))
        elif "Verifies" not in out:
            raise ToolError(f"unexpected output: {out.strip()[-200:]}")
        names = sorted(set(re.findall(r"certificate DN: (.+)", out)))
        sizes = [int(n) for n in re.findall(r"key algorithm: RSA\n.*?key size \(bits\): (\d+)", out)]
        if sizes and min(sizes) < 2048:
            findings.append(Finding("weak-signing-key", f"Signing key is only {min(sizes)} bits", "medium",
                                    evidence=f"RSA {min(sizes)}", masvs="MASVS-CRYPTO-1", cwe="CWE-326",
                                    recommendation="Rotate to a 2048-bit or larger key with signature scheme v3."))
        return self.result(findings=findings, facts={"Signer": "; ".join(names)} if names else {})


class Apkid(Tool):
    id = "apkid"
    name = "APKiD"
    license = "GPL-3.0 or commercial"
    url = "https://github.com/rednaga/APKiD"
    summary = "Identify packers, obfuscators and anti-analysis code"
    timeout = 180
    binaries = ("apkid",)
    version_args = ("--help",)
    latest = "pypi:apkid"
    TITLES = {"packer": "App is packed", "obfuscator": "Obfuscator detected", "anti_vm": "Emulator detection",
              "anti_debug": "Debugger detection", "anti_disassembly": "Anti-disassembly code",
              "anti_root": "Root detection", "protector": "Protector detected", "abnormal": "Abnormal file structure"}

    def version(self) -> str | None:
        if known := proc.installed_version(self.id):
            return known
        out = proc.quick([self.binary(), "--help"]) if self.binary() else ""
        match = re.search(r"APKiD (\d+(?:\.\d+)+)", out)
        return match.group(1) if match else None

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        data = last_json(proc.run([self.binary(), "-j", str(target.path)], timeout, log(config, self)))
        hits: dict[str, dict[str, set[str]]] = {}
        for entry in data.get("files", []):
            member = entry["filename"].rpartition("!")[2]
            for kind, names in entry.get("matches", {}).items():
                for name in names:
                    hits.setdefault(kind, {}).setdefault(name, set()).add(member)
        findings = [
            Finding(f"apkid-{kind}", self.TITLES[kind], "info", evidence=", ".join(sorted(names)),
                    location=locations(sorted(set().union(*names.values()))), masvs="MASVS-RESILIENCE-3",
                    description="Static results for this app may be incomplete." if kind == "packer" else "")
            for kind, names in hits.items() if kind in self.TITLES
        ]
        compiler = ", ".join(sorted(hits.get("compiler", {})))
        return self.result(findings=findings, facts={"Compiler": compiler} if compiler else {})


class Quark(Tool):
    id = "quark"
    name = "Quark-Engine"
    license = "GPL-3.0"
    url = "https://github.com/quark-engine/quark-engine"
    summary = "Score suspicious behaviour against a rule set"
    timeout = 600
    binaries = ("quark",)
    latest = "pypi:quark-engine"

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        out = fresh(config.workdir(self.id)) / "quark.json"
        # It leaves a log in the current folder.
        rules = proc.tools_home() / "opt" / "quark-rules" / "rules"
        proc.run([self.binary(), "-a", str(target.path), "-s", *(["-r", str(rules)] if rules.is_dir() else []), "-o", str(out)], timeout, log(config, self), out.parent)
        data = read_json(out, self.name)
        findings = []
        for crime in data.get("crimes", []):
            confidence = int(str(crime.get("confidence", "0")).rstrip("%") or 0)
            if confidence < 80:
                continue
            findings.append(Finding(
                f"quark-{crime.get('rule', '').removesuffix('.json')}", str(crime.get("crime", "")),
                "info",
                evidence=f"confidence {confidence}%; labels: {', '.join(crime.get('label', []))}",
                description="A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.",
            ))
        return self.result(findings=findings, artifacts={"quark": str(out)}, facts={
            "Quark threat level": f"{data.get('threat_level', 'unknown')} (score {data.get('total_score', '?')})"})


class Mobsfscan(Tool):
    id = "mobsfscan"
    name = "mobsfscan"
    license = "LGPL-3.0"
    url = "https://github.com/MobSF/mobsfscan"
    summary = "Source rules for crypto, WebView, SQL, logging and TLS mistakes"
    timeout = 600
    needs = ("jadx",)
    binaries = ("mobsfscan",)
    latest = "pypi:mobsfscan"
    LEVELS = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}
    # Rules that report something the code does not do. Their names alone read as if it did.
    MISSING: ClassVar[dict[str, str]] = {
        "android_certificate_pinning": "No certificate pinning found in the code",
        "android_ssl_pinning": "No certificate pinning found in the code",
        "android_certificate_transparency": "Certificate transparency is not enforced",
        "android_prevent_screenshot": "Screenshots are not blocked",
        "android_root_detection": "No root detection found",
        "android_detect_tapjacking": "No protection against tapjacking found",
        "android_tapjacking": "No protection against tapjacking found",
        "android_safetynet": "No device integrity check found (SafetyNet or Play Integrity)",
        "android_safetynet_api": "No device integrity check found (SafetyNet or Play Integrity)",
    }

    def precheck(self, target: Target, config: RunConfig) -> None:
        sources(config)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        root = sources(config)
        out = fresh(config.workdir(self.id)) / "mobsfscan.json"
        # It runs semgrep, which lives beside it in the same environment.
        path = os.pathsep.join([str(Path(os.path.realpath(self.binary())).parent), os.environ.get("PATH", "")])
        proc.run([self.binary(), "--json", "-o", str(out), *map(str, own_code(root))], timeout, log(config, self), ok=(0, 1),
                 env={"PATH": path, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"})
        data = read_json(out, self.name)
        if any(isinstance(e, str) and "semgrep not found" in e for e in data.get("errors", [])):
            raise ToolError("semgrep is missing, so the code rules did not run; reinstall with: argus install mobsfscan")
        findings = []
        for rule, hit in data.get("results", {}).items():
            meta, files = hit["metadata"], hit.get("files") or []
            places = [(Path(f["file_path"]), f) for f in files]
            names = [f"{p.relative_to(root) if p.is_relative_to(root) else p}:{f['match_lines'][0]}" for p, f in places]
            own = [n for n in names if not is_library(n)]
            severity = self.LEVELS.get(meta.get("severity"), "info")
            if names and not own:
                severity = "info"
            shown = next((f for n, (_p, f) in zip(names, places, strict=True) if n in own), None)
            title = rule.replace("_", " ").capitalize() if names else self.MISSING.get(rule, rule.replace("_", " ").capitalize())
            findings.append(Finding(
                rule, title + (" (library code only)" if names and not own else ""), severity,
                description=meta.get("description", ""), location=locations(own or names),
                evidence=shown["match_string"].strip()[:300] if shown else "", secret=bool(shown) and rule.startswith("hardcoded_"),
                masvs=meta.get("masvs", ""), cwe=meta.get("cwe", "").split(":")[0]))
        return self.result(findings=findings, artifacts={"mobsfscan": str(out)})


class Trufflehog(Tool):
    id = "trufflehog"
    name = "TruffleHog"
    platforms = ("android", "ios")
    license = "AGPL-3.0"
    url = "https://github.com/trufflesecurity/trufflehog"
    summary = "Over 800 credential detectors, without contacting any provider"
    timeout = 600
    binaries = ("trufflehog",)
    latest = "github:trufflesecurity/trufflehog"

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        roots = [unpacked(target, config)]
        if src := config.artifacts.get("jadx_sources"):
            roots.append(Path(src))
        # --no-verification: verifying would send each candidate key to its provider.
        out = proc.run([self.binary(), "filesystem", "--no-verification", "--no-update", "--json", *map(str, roots)], timeout,
                       log(config, self))
        findings, seen = [], set()
        for hit in json_lines(out):
            raw = hit.get("Raw")
            if not raw or (hit.get("DetectorName"), raw) in seen:
                continue
            seen.add((hit.get("DetectorName"), raw))
            where = hit["SourceMetadata"]["Data"]["Filesystem"]
            path = Path(where["file"])
            name = next((str(path.relative_to(r)) for r in roots if path.is_relative_to(r)), str(path))
            findings.append(Finding(
                f"trufflehog-{hit['DetectorName'].lower()}", f"{hit['DetectorName']} credential (unverified candidate)",
                "low" if is_library(name) else "medium", evidence=raw, secret=True,
                location=f"{name}:{where['line']}" if where.get("line") else name, masvs="MASVS-STORAGE-1", cwe="CWE-798",
                recommendation="Confirm by hand. If it is real, revoke it and keep it on a server."))
        return self.result(findings=findings, artifacts={"unpacked": str(roots[0])})


class Radare2(Tool):
    id = "radare2"
    name = "radare2"
    platforms = ("android", "ios")
    license = "LGPL-3.0"
    url = "https://github.com/radareorg/radare2"
    summary = "Binary protections in native libraries and the iOS executable"
    binaries = ("rabin2",)
    version_args = ("-v",)
    latest = "github:radareorg/radare2"
    ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")

    def native_libs(self, target: Target) -> list[str]:
        with zipfile.ZipFile(target.path) as zf:
            names = zf.namelist()
        for abi in self.ABIS:  # the same libraries repeat for every ABI; one set is enough
            if found := [n for n in names if re.fullmatch(rf"lib/{abi}/[^/]+\.so", n)]:
                return found
        return []

    def precheck(self, target: Target, config: RunConfig) -> None:
        if target.platform == "android" and not self.native_libs(target):
            raise PhaseSkipped("the APK has no native libraries")

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        clock = proc.Deadline(timeout)
        root = unpacked(target, config)
        if target.platform == "ios":
            return self.mach_o(ios_binary(target, root), config, clock)
        hits: dict[str, list[str]] = {}
        names = self.native_libs(target)
        for name in names:
            info = last_json(proc.run([self.binary(), "-Ij", str(root / name)], clock.left, log(config, self), ok=None))["info"]
            for problem, bad in (("canary", not info.get("canary")), ("nx", not info.get("nx")),
                                 ("relro", info.get("relro") in (None, "", "no"))):
                if bad:
                    hits.setdefault(problem, []).append(name)
        text = {"canary": ("Native libraries without stack canaries", "low", "CWE-693", "Build with -fstack-protector-strong."),
                "nx": ("Native libraries with an executable stack", "medium", "CWE-693", "Link with -z noexecstack."),
                "relro": ("Native libraries without RELRO", "low", "CWE-693", "Link with -z relro -z now.")}
        return self.result(
            findings=[Finding(f"native-{k}", text[k][0], text[k][1], evidence=f"{len(v)} of {len(names)} libraries",
                              location=locations(v), masvs="MASVS-CODE-4", cwe=text[k][2], recommendation=text[k][3])
                      for k, v in hits.items()],
            facts={"Native libraries": len(names)})

    def mach_o(self, path: Path, config: RunConfig, clock: proc.Deadline) -> PhaseResult:
        arch = ["-a", "arm", "-b", "64"]
        out = proc.run([self.binary(), *arch, "-Ij", str(path)], clock.left, log(config, self), ok=None)
        info = last_json(out)["info"]
        imports = proc.run([self.binary(), *arch, "-ij", str(path)], clock.left, ok=None)
        names = {i.get("name", "") for i in last_json(imports).get("imports", [])}
        findings = []

        def add(id_, title, severity, evidence, fix, cwe="CWE-693"):
            findings.append(Finding(id_, title, severity, evidence=evidence, location=path.name, masvs="MASVS-CODE-4", cwe=cwe,
                                    recommendation=fix))

        if info.get("crypto"):
            add("fairplay", "Executable is encrypted (FairPlay)", "info", "cryptid is set",
                "Dump a decrypted copy from a jailbroken device with bagbak; static results are incomplete until then.", "")
        if not info.get("pic"):
            add("no-pie", "Executable is not position independent", "medium", "PIE flag is missing", "Build with -pie.")
        if not info.get("canary"):
            add("no-canary", "Executable has no stack canaries", "low", "___stack_chk_guard is not imported",
                "Build with -fstack-protector-all.")
        if info.get("lang") == "objc" and not any("objc_release" in n or "objc_storeStrong" in n for n in names):
            add("no-arc", "Automatic Reference Counting looks unused", "low", "objc_release is not imported", "Build with ARC on.")
        risky = sorted({n.lstrip("_") for n in names} & {"strcpy", "strcat", "sprintf", "gets", "vsprintf", "stpcpy", "tmpnam"})
        if risky:
            add("unsafe-functions", "Unsafe C functions are imported", "low", ", ".join(risky), "Use the bounded variants.", "CWE-676")
        weak = sorted({n.lstrip("_") for n in names} & {"CC_MD5", "CC_SHA1", "CC_MD5_Init", "CC_SHA1_Init"})
        if weak:
            findings.append(Finding("weak-hash", "Weak hash functions are imported", "low", evidence=", ".join(weak),
                                    location=path.name, masvs="MASVS-CRYPTO-1", cwe="CWE-328", recommendation="Use SHA-256."))
        return self.result(findings=findings, facts={"Executable": f"{info.get('class')} {info.get('arch')}{info.get('bits')}"})


def ios_binary(target: Target, root: Path) -> Path:
    with zipfile.ZipFile(target.path) as zf:
        base = archive.app_dir(zf)
        info = archive.load_plist(archive.read_member(zf, base + "Info.plist"))
    name = str(info.get("CFBundleExecutable") or Path(base).stem)
    path = (root / base / name).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        raise PhaseSkipped(f"the app's executable ({name}) is not in the IPA")
    return path


class Androbugs(Tool):
    id = "androbugs"
    name = "AndroBugs"
    license = "GPL-3.0"
    url = "https://github.com/AndroBugs/AndroBugs_Framework"
    summary = "Classic vulnerability vectors (unmaintained since 2015, needs Python 2, runs in Docker)"
    binaries = ("androbugs",)
    LEVELS = {"Critical": "high", "Warning": "medium", "Notice": "low"}

    def version(self) -> str | None:
        return "1.0.0"

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        work = fresh(config.workdir(self.id))
        local_copy(target, work)
        proc.run([self.binary(), str(work), "-f", "/work/target.apk", "-v", "-o", "/work/report"], timeout, log(config, self))
        reports = list((work / "report").glob("*.txt"))
        if not reports:
            raise ToolError("no report was written")
        findings, text = [], reports[0].read_text(encoding="utf-8", errors="replace")
        pattern = r"^\[(Critical|Warning|Notice)\]\s+(.*?)\s*\(Vector ID: (\w+)\):\n(.*?)(?=^\[\w+\]|^-{20}|\Z)"
        for level, title, vector, body in re.findall(pattern, text, re.M | re.S):
            findings.append(Finding(f"androbugs-{vector}", re.sub(r"<[^>]*>", "", title).strip(), self.LEVELS[level],
                                    description=" ".join(body.split())[:1500]))
        return self.result(findings=findings, artifacts={"androbugs": str(reports[0])})


class Stacoan(Tool):
    id = "stacoan"
    name = "StaCoAn"
    license = "MIT"
    url = "https://github.com/vincentcox/StaCoAn"
    summary = "Keyword triage with a browsable source tree (unmaintained)"
    timeout = 600
    binaries = ("stacoan",)

    def version(self) -> str | None:
        return "0.90"

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        work = fresh(config.workdir(self.id))
        # It writes beside its own source and builds a shell command from the file name, so it gets a
        # private folder of links and a copy of the target with a harmless name.
        source = proc.tools_home() / "opt" / "stacoan" / "src"
        for item in source.iterdir():
            if item.name == "config.ini":
                (work / item.name).write_text(item.read_text())
            else:
                (work / item.name).symlink_to(item)
        local_copy(target, work)
        output = proc.run([self.binary(), "--disable-browser", "--disable-server", "-p", "target.apk"], timeout,
                          log(config, self), cwd=work, ok=None)
        if "sorted_tosort" in output:
            return self.result()  # it crashes while listing its top findings when there are none
        start = work / "target_apk" / "report" / "start.html"
        if not start.exists():
            raise ToolError("no report was written")
        chips = re.findall(r'grade-(\d+)">[^<]*</i>([^<]*?) : (\d+)</div>', start.read_text(encoding="utf-8", errors="replace"))
        return self.result(artifacts={"stacoan": str(start)}, findings=[
            Finding("stacoan-keyword", f"Keyword match: {word}", "low" if int(grade) >= 60 else "info",
                    evidence=f"{count} matches, importance {grade} of 100") for grade, word, count in chips])


class Apkhunt(Tool):
    id = "apkhunt"
    name = "APKHunt"
    license = "GPL-3.0"
    url = "https://github.com/Cyber-Buddy/APKHunt"
    summary = "Static checks mapped to OWASP MASVS groups"
    timeout = 900
    binaries = ("apkhunt",)

    def version(self) -> str | None:
        changes = proc.tools_home() / "opt" / "apkhunt" / "CHANGELOG.md"
        match = re.search(r"\d+\.\d+\.\d+", changes.read_text(errors="replace")) if changes.exists() else None
        return match.group(0) if match else None

    latest = "github:Cyber-Buddy/APKHunt"

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        work = fresh(config.workdir(self.id))
        out = work / "apkhunt.json"
        proc.run([self.binary(), str(target.path), str(out)], timeout, log(config, self), env={
            "ARGUS_OFFLINE": "1" if config.offline else "0", "APKHUNT_STATE_DIR": str(work), "SECRET_KEY": os.urandom(16).hex()})
        findings = []
        for item in read_json(out, self.name)["findings"]:
            place = re.sub(r"^.*?/jadx_output/(sources/|resources/)?", "", item.get("file", ""))
            severity = item.get("severity", "Info").lower()
            findings.append(Finding(
                item["id"], item.get("rule_title") or item["id"],
                "info" if is_library(place) else severity if severity in self.LEVELS else "info",
                description=item.get("desc", ""), evidence=str(item.get("code", "")).strip()[:300],
                location=f"{place}:{item['line']}" if item.get("line") else place,
                masvs=item.get("masvs", ""), cwe=item.get("cwe", "") or ""))
        return self.result(findings=merge(findings), artifacts={"apkhunt": str(out)})

    LEVELS = ("critical", "high", "medium", "low", "info")


class Ohmyg0sh(Tool):
    id = "ohmyg0sh"
    name = "ohmyg0sh"
    license = "MIT"
    url = "https://github.com/mathtechstudio/ohmyg0sh"
    latest = "github:mathtechstudio/ohmyg0sh"
    summary = "Credential patterns for cloud, payment and developer services"
    timeout = 600
    binaries = ("ohmyg0sh",)
    NOISE = ("LinkFinder", "IP_Address")

    def version(self) -> str | None:
        return proc.installed_version(self.id)  # the container prints a banner without its version

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        work = fresh(config.workdir(self.id))
        local_copy(target, work)
        proc.run([self.binary(), str(work), "-f", "/work/target.apk", "--json", "-o", "/work/result.json"], timeout,
                 log(config, self))
        findings = []
        for group in read_json(work / "result.json", self.name).get("results", []):
            matches = [str(m).strip("\"'") for m in group.get("matches", [])]
            if group["name"] in self.NOISE:
                if matches:
                    findings.append(Finding(f"ohmyg0sh-{group['name'].lower()}", f"{group['name'].replace('_', ' ')}: {len(matches)} matches",
                                            "info", evidence=", ".join(matches[:15])))
                continue
            findings += [Finding(f"ohmyg0sh-{group['name'].lower()}", f"{group['name'].replace('_', ' ')} (candidate)", "medium", evidence=m,
                                 secret=True, masvs="MASVS-STORAGE-1", cwe="CWE-798") for m in matches[:20]]
        return self.result(findings=findings, artifacts={"ohmyg0sh": str(work / "result.json")})


class Retire(Tool):
    id = "retire"
    name = "Retire.js"
    platforms = ("android", "ios")
    license = "Apache-2.0"
    url = "https://github.com/RetireJS/retire.js"
    summary = "JavaScript libraries with known vulnerabilities in hybrid apps and web pages"
    timeout = 300
    binaries = ("retire",)
    latest = "npm:retire"
    KINDS = (".js", ".bundle", ".jsbundle")
    LEVELS: ClassVar[dict[str, str]] = {"critical": "high", "high": "high", "medium": "medium", "low": "low"}

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        known = proc.tools_home() / "opt" / "retire" / "vulnerabilities.json"
        if not known.is_file():
            raise ToolError("the list of known vulnerabilities is missing; fetch it with: argus install retire --update")
        with zipfile.ZipFile(target.path) as zf:
            if not any(n.lower().endswith(self.KINDS) for n in zf.namelist()):
                raise PhaseSkipped("the app contains no JavaScript files")
        root, work = unpacked(target, config), fresh(config.workdir(self.id))
        out = work / "retire.json"
        # A local list, so that nothing is fetched. It exits with 13 when it found something.
        proc.run([self.binary(), "--path", str(root), "--jsrepo", str(known), "--cachedir", str(work / "cache"),
                  "--ext", ",".join(k[1:] for k in self.KINDS), "--outputformat", "json", "--outputpath", str(out)],
                 timeout, log(config, self), cwd=work, ok=(0, 13))
        libraries: dict[tuple[str, str], tuple[set[str], list[dict]]] = {}
        for entry in read_json(out, self.name).get("data", []):
            path = Path(entry["file"])
            name = str(path.relative_to(root)) if path.is_relative_to(root) else path.name
            for library in entry.get("results", []):
                if problems := library.get("vulnerabilities"):
                    places, _ = libraries.setdefault((library["component"], library["version"]), (set(), problems))
                    places.add(name)
        findings = []
        for (component, version), (places, problems) in sorted(libraries.items()):
            levels = [self.LEVELS.get(p.get("severity", ""), "low") for p in problems]
            fixed = [b for p in problems if (b := p.get("below")) and "999" not in b]  # 1.999 stands for "every 1.x"
            findings.append(Finding(
                f"retire-{component}", f"JavaScript library with known vulnerabilities: {component} {version}",
                min(levels, key=("high", "medium", "low").index), location=locations(sorted(places)),
                description="; ".join(dict.fromkeys(s for p in problems if (s := p.get("identifiers", {}).get("summary"))))[:1500],
                evidence=f"{len(problems)} known: {', '.join(self.names(problems))}"[:600],
                masvs="MASVS-CODE-3", cwe="CWE-1395",
                recommendation=f"Update {component}"
                               + (f" to {max(fixed, key=versions.key)} or newer." if len(fixed) == len(problems)
                                  else ", or replace it: some of these have no fixed version.")))
        checked = date.fromtimestamp(known.stat().st_mtime).isoformat()
        return self.result(findings=findings, facts={"JavaScript libraries": f"{len(libraries)} with known vulnerabilities (list of {checked})"},
                           artifacts={"retire": str(out)})

    @staticmethod
    def names(problems: list[dict]) -> list[str]:
        """The CVE number of each problem, or the best other name it has."""
        found = []
        for problem in problems:
            ids = problem.get("identifiers", {})
            found += ids.get("CVE") or [ids.get("githubID") or ids.get("summary") or "unnamed"]
        return list(dict.fromkeys(found))


STATIC = (Apktool, Jadx, Apksigner, Apkid, Radare2, Quark, Mobsfscan, Trufflehog, Ohmyg0sh, Apkhunt, Androbugs, Stacoan, Retire)
