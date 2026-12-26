"""Slow, deep or licensed analysis. Every phase here is off until the user turns it on."""

from __future__ import annotations

import json
import os
import re
import shlex
from pathlib import Path

from .. import proc
from ..model import Finding, PhaseResult, PhaseSkipped, RunConfig, Target, ToolError
from .base import Tool
from .common import fresh, is_library, locations, merge, read_json, sources, unpacked
from .dynamic import DATA
from .static import Radare2, ios_binary, log

# Calls worth a look by hand, because the caller has to get lengths or quoting right.
RISKY = {"strcpy", "strcat", "sprintf", "vsprintf", "gets", "stpcpy", "scanf", "sscanf", "system", "popen", "mktemp", "tmpnam"}


class Disassembler(Tool):
    """Shared by Ghidra and IDA: run a script over each native binary and read the same export format."""

    platforms = ("android", "ios")
    tier = "advanced"
    opt_in = True
    timeout = 1800

    def precheck(self, target: Target, config: RunConfig) -> None:
        if target.platform == "android" and not Radare2().native_libs(target):
            raise PhaseSkipped("the APK has no native libraries")

    def analyze(self, path: Path, work: Path, out: Path, timeout: float, config: RunConfig) -> None:
        raise NotImplementedError

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        clock, work = proc.Deadline(timeout), fresh(config.workdir(self.id))
        root, out = unpacked(target, config), work / "symbols.tsv"
        if target.platform == "ios":
            files = [ios_binary(target, root)]
        else:
            # Framework engines take hours to analyze and are not the app's own code.
            engines = re.compile(r"lib(flutter|reactnative.*|hermes.*|unity|il2cpp|monodroid|monosgen.*|jsc|v8.*|c\+\+_shared|crashlytics.*|sqlite.*|realm.*)\.so$")
            files = [root / n for n in Radare2().native_libs(target) if not engines.search(n)]
            if not files:
                raise PhaseSkipped("the APK has only well-known framework libraries")
        for file in files:
            self.analyze(file, work, out, clock.left, config)
        if not out.exists():
            raise ToolError("no symbols were exported; see the log")
        risky: dict[str, set[str]] = {}
        anti_debug: set[str] = set()
        entries = 0
        for line in out.read_text(encoding="utf-8", errors="replace").splitlines():
            name, _, rest = line.partition("\t")
            kind, _, symbol = rest.partition("\t")
            entries += kind == "jni"
            plain = symbol.lstrip("_").split("@")[0]
            if kind == "import" and plain == "ptrace":
                anti_debug.add(name)
            if kind == "import" and plain in RISKY:
                risky.setdefault(name, set()).add(plain)
        findings = []
        if risky:
            findings.append(Finding(
                f"{self.id}-risky-calls", "Native code uses error-prone C functions", "low", masvs="MASVS-CODE-4", cwe="CWE-676",
                evidence="; ".join(f"{n}: {', '.join(sorted(s))}" for n, s in sorted(risky.items())), location=locations(risky)))
        if anti_debug:
            findings.append(Finding(f"{self.id}-ptrace", "Native code can detect or block debuggers", "info", masvs="MASVS-RESILIENCE-4",
                                    evidence="ptrace is imported", location=locations(sorted(anti_debug))))
        return self.result(findings=findings, artifacts={self.id: str(out)}, facts={
            "Binaries disassembled": str(len(files)), **({"JNI entry points": str(entries)} if target.platform == "android" else {})})


class Ghidra(Disassembler):
    id = "ghidra"
    name = "Ghidra"
    license = "Apache-2.0"
    url = "https://github.com/NationalSecurityAgency/ghidra"
    latest = "github:NationalSecurityAgency/ghidra"
    summary = "Disassemble the native libraries or the iOS executable"
    binaries = ("analyzeHeadless",)

    def binary(self) -> str | None:
        homes = [os.environ.get("GHIDRA_HOME"), "/usr/share/ghidra", "/opt/ghidra"]
        return proc.which("analyzeHeadless") or next(
            (str(p) for h in homes if h and os.access(p := Path(h) / "support" / "analyzeHeadless", os.X_OK)), None)

    def version(self) -> str | None:
        if known := proc.installed_version(self.id):
            return known
        path = Path(self.binary() or "/").parent.parent / "Ghidra" / "application.properties"
        match = re.search(r"^application\.version=(\S+)", path.read_text(), re.M) if path.is_file() else None
        return match.group(1) if match else None

    def analyze(self, path: Path, work: Path, out: Path, timeout: float, config: RunConfig) -> None:
        proc.run([self.binary(), str(work), "argus", "-import", str(path), "-scriptPath", str(DATA.joinpath("ghidra")),
                  "-postScript", "ArgusExport.java", str(out), "-deleteProject"], timeout, log(config, self))


class IdaPro(Disassembler):
    id = "ida"
    name = "IDA Pro"
    license = "proprietary"
    commercial = True
    url = "https://hex-rays.com/ida-pro"
    summary = "The same with your own licensed copy of IDA Pro"
    binaries = ("idat", "idat64")
    hint = "buy a license at hex-rays.com, then put idat on your PATH or set IDA_HOME"

    def binary(self) -> str | None:
        home = os.environ.get("IDA_HOME")
        inside = next((str(p) for n in self.binaries if home and os.access(p := Path(home) / n, os.X_OK)), None)
        return inside or proc.which(*self.binaries)

    def version(self) -> str | None:
        return None  # asking would open a database

    def analyze(self, path: Path, work: Path, out: Path, timeout: float, config: RunConfig) -> None:
        script = f"-S{shlex.quote(str(DATA.joinpath('ida_export.py')))} {shlex.quote(str(out))}"
        proc.run([self.binary(), "-A", "-c", f"-o{work / path.name}.idb", f"-L{work / 'ida.log'}", script, str(path)],
                 timeout, log(config, self), env={"TERM": "xterm"})


class MarianaTrench(Tool):
    id = "mariana-trench"
    name = "Mariana Trench"
    tier = "advanced"
    license = "MIT"
    url = "https://github.com/facebook/mariana-trench"
    summary = "Follow untrusted input to dangerous calls, using the APK and the JADX source"
    timeout = 1800
    needs = ("jadx",)
    binaries = ("mariana-trench",)
    version_args = ("--help",)
    latest = "pypi:mariana-trench"
    opt_in = True

    @staticmethod
    def platform_jar(config: RunConfig) -> Path:
        home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
        found = [Path(config.options["android_jar"])] if config.options.get("android_jar") else []
        found += sorted(Path(home).glob("platforms/android-*/android.jar"), key=lambda p: int("0" + re.sub(r"\D", "", p.parent.name)),
                        reverse=True) if home else []
        found += (proc.tools_home() / "opt" / "android-platform").rglob("android.jar")
        jar = next((p for p in found if p.is_file()), None)
        if jar is None:
            raise PhaseSkipped("needs the Android SDK's android.jar; install it with: argus install mariana-trench, or set ANDROID_HOME")
        return jar

    def precheck(self, target: Target, config: RunConfig) -> None:
        self.platform_jar(config)
        sources(config)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        work = fresh(config.workdir(self.id))
        jars = work / "jars.json"
        jars.write_text(json.dumps([str(self.platform_jar(config))]))
        proc.run([self.binary(), "--system-jar-configuration-path", str(jars), "--apk-path", str(target.path),
                  "--source-root-directory", str(sources(config)), "--output-directory", str(work)],
                 timeout, log(config, self), cwd=work)
        names = read_json(work / "metadata.json", self.name).get("codes", {})
        findings = []
        for shard in sorted(work.glob("model@*.json")):
            for line in shard.read_text(encoding="utf-8").splitlines():
                if not line.startswith("{"):
                    continue
                model = json.loads(line)
                for issue in model.get("issues") or []:
                    findings.append(self.finding(issue, model, names))
        # The same flow is often reported once for every caller.
        unique = {(f.id, f.location): f for f in findings}
        return self.result(findings=merge(unique.values()), artifacts={"mariana_trench": str(work)})

    def finding(self, issue: dict, model: dict, names: dict[str, str]) -> Finding:
        rule = str(issue.get("rule"))
        place = issue.get("position") or model.get("position") or {}
        path, line = place.get("path", ""), place.get("line")
        method = model.get("method")
        method = method if isinstance(method, str) else (method or {}).get("name", "")
        library = is_library(path)
        title = names.get(rule, f"rule {rule}")
        return Finding(f"mt-{rule}", f"{title}{' (library code)' if library else ''}", "info" if library else "medium",
                       location=f"{path}:{line}" if line else path, evidence=method[:300], masvs="MASVS-CODE-4", cwe="CWE-20",
                       description="A possible path for untrusted data. Check by hand whether an attacker controls it.")


class Appshark(Tool):
    id = "appshark"
    name = "Appshark"
    tier = "advanced"
    license = "Apache-2.0"
    url = "https://github.com/bytedance/appshark"
    summary = "Data-flow rules for zip slip, intent redirection, provider traversal and more"
    timeout = 1800
    binaries = ("appshark",)
    latest = "github:bytedance/appshark"
    opt_in = True

    def version(self) -> str | None:
        return proc.installed_version(self.id)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        rules = proc.tools_home() / "opt" / "appshark-rules" / "config" / "rules"
        names = sorted(p.name for p in rules.glob("*.json"))
        if not names:
            raise ToolError("its rule files are missing; run: argus install appshark")
        work = fresh(config.workdir(self.id))
        job = work / "job.json5"
        job.write_text(json.dumps({"apkPath": str(target.path), "out": str(work / "out"), "rulePath": str(rules),
                                   "rules": ",".join(names), "maxPointerAnalyzeTime": max(60, timeout // 3)}))
        proc.run([self.binary(), str(job)], timeout, log(config, self))
        path = work / "out" / "results.json"
        report = read_json(path, self.name)
        return self.result(findings=self.findings(report), artifacts={"appshark": str(path)}, facts={"Rules": str(len(names))})

    @staticmethod
    def findings(report: dict) -> list[Finding]:
        out = []
        for category, items in (report.get("SecurityInfo") or {}).items():
            for name, item in items.items():
                places = [str((v.get("details") or {}).get("position", "")).strip("<>") for v in item.get("vulners") or []]
                own = [p for p in places if not is_library(p.replace(".", "/"))]
                out.append(Finding(f"appshark-{name}", f"{item.get('name') or name} ({category})", "medium" if own else "info",
                                   description=str(item.get("detail") or ""), location=locations(own or places), masvs="MASVS-CODE-4",
                                   evidence=f"{len(places)} flows"))
        return out


class AppSweep(Tool):
    id = "appsweep"
    name = "AppSweep"
    platforms = ("android", "ios")
    tier = "advanced"
    license = "proprietary service"
    commercial = True
    url = "https://appsweep.guardsquare.com"
    summary = "Upload the app to your own Guardsquare AppSweep account"
    timeout = 900
    binaries = ("guardsquare",)
    network = True
    api_key = "appsweep"
    opt_in = True
    hint = "follow the CLI steps at help.guardsquare.com"

    def precheck(self, target: Target, config: RunConfig) -> None:
        if not config.allow_upload:
            raise PhaseSkipped("it only works by uploading the app; add --allow-upload if you agree to that")

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        out = proc.run([self.binary(), "scan", str(target.path), "--format", "{{.ID}}"], timeout, log(config, self),
                       env={"APPSWEEP_API_KEY": config.api_keys[self.api_key]})
        build = out.strip().splitlines()[-1].strip() if out.strip() else ""
        if not re.fullmatch(r"[\w-]{6,}", build):
            raise ToolError("the upload did not return a build number")
        return self.result(reason="the results are in your AppSweep account",
                           facts={"AppSweep results": f"https://appsweep.guardsquare.com/builds/{build}"})


class ExternalTool(Tool):
    """A command from the ``external_tools`` setting, so a new tool needs no code.

    {target}, {unpacked}, {sources} and {output} are replaced in the command. There is no shell.
    """

    tier = "external"
    opt_in = True
    FIELDS = {"id", "name", "command", "platforms", "timeout", "license", "network", "summary", "commercial", "findings", "ok"}

    def __init__(self, spec: dict, taken: set[str]):
        from ..settings import ConfigError

        def bad(text: str) -> ConfigError:
            return ConfigError(f"external_tools: {spec.get('id', '?') if isinstance(spec, dict) else spec}: {text}")

        if not isinstance(spec, dict):
            raise bad("each tool is a set of fields")
        if unknown := set(spec) - self.FIELDS:
            raise bad(f"unknown fields {', '.join(sorted(map(str, unknown)))}")
        command = spec.get("command")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(spec.get("id", ""))) or spec["id"] in taken:
            raise bad("id must be new and use only a-z, 0-9 and -")
        if not isinstance(command, list) or not command or not all(isinstance(c, str) for c in command):
            raise bad('command must be a list, for example ["mytool", "{target}"]')
        platforms = spec.get("platforms", ["android", "ios"])
        if not isinstance(platforms, list) or not set(platforms) <= {"android", "ios"}:
            raise bad("platforms can hold android and ios")
        timeout = spec.get("timeout", 600)
        if not isinstance(timeout, int) or timeout < 1:
            raise bad("timeout must be a number of seconds")
        self.rules = []
        for rule in spec.get("findings") or []:
            try:
                self.rules.append((re.compile(rule["pattern"], re.M), Finding(
                    f"{spec['id']}-{len(self.rules) + 1}", str(rule["title"]), rule.get("severity", "info"))))
            except (KeyError, TypeError, ValueError, re.error) as exc:
                raise bad(f"a findings entry needs a valid pattern, a title and a severity ({exc})") from exc
        self.id, self.name, self.command = spec["id"], str(spec.get("name", spec["id"])), command
        self.platforms, self.timeout, self.binaries = tuple(platforms), timeout, (command[0],)
        self.license, self.network = str(spec.get("license", "not stated")), bool(spec.get("network", False))
        self.commercial, self.summary = bool(spec.get("commercial", False)), str(spec.get("summary", "Added in your settings"))
        self.ok = tuple(spec.get("ok") or (0,))
        self.hint = "the instructions of whoever publishes it"

    def version(self) -> str | None:
        return None

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        work = fresh(config.workdir(self.id))
        needed = " ".join(self.command)
        values = {"{target}": str(target.path), "{output}": str(work)}
        if "{unpacked}" in needed:
            values["{unpacked}"] = str(unpacked(target, config))
        if "{sources}" in needed:
            values["{sources}"] = str(sources(config))
        argv = [re.sub(r"\{(target|output|unpacked|sources)\}", lambda m: values[m.group(0)], part) for part in self.command]
        text = proc.run(argv, timeout, log(config, self), cwd=work, ok=self.ok)
        findings = []
        for pattern, model in self.rules:
            if hits := list(dict.fromkeys(m.group(0)[:200] for m in pattern.finditer(text))):
                findings.append(Finding(model.id, model.title, model.severity, evidence=locations(hits, 10)))
        return self.result(findings=findings, artifacts={self.id: str(work)})


ADVANCED = (Ghidra, MarianaTrench, Appshark, IdaPro, AppSweep)
