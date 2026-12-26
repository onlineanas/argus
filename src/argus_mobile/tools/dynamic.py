"""Phases that need the confirmed test device. The phase manager keeps them all off without one."""

from __future__ import annotations

import json
import re
import shutil
import socket
import tarfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from importlib import resources
from pathlib import Path

from .. import proc
from ..checks import secrets
from ..model import Finding, PhaseResult, PhaseSkipped, RunConfig, Skip, Target, ToolError
from ..ui import say
from .adb import Device
from .base import Tool
from .common import json_lines, locations

DATA = resources.files("argus_mobile").joinpath("data")
SECONDS = 60
COPY_LIMIT = 300 << 20


def seconds(config: RunConfig, limit: float) -> int:
    """How long to watch the app: the ``dynamic_seconds`` option, within the phase's limit."""
    try:
        wanted = int(config.options.get("dynamic_seconds", SECONDS))
    except (TypeError, ValueError):
        wanted = SECONDS
    return max(1, min(wanted, int(limit) - 30)) if limit > 31 else 1


def log(config: RunConfig, tool: Tool) -> Path:
    return config.run_dir / "logs" / f"{tool.id}.log"


def frida_python() -> str | None:
    """The Python that has the frida module: Argus's own copy, or the one the frida command runs on."""
    own = proc.tools_home() / "venvs" / "frida" / "bin" / "python"
    if own.exists():
        return str(own)
    command = proc.which("frida")
    try:
        first = Path(command).read_text(encoding="utf-8", errors="replace").splitlines()[0] if command else ""
    except (OSError, IndexError):
        return None
    return first[2:].split()[0] if first.startswith("#!") and "python" in first and "env " not in first else (
        proc.which("python3") if "python" in first else None)


def need_frida_server(config: RunConfig) -> None:
    if not re.search(r"^\s*\d+\s+\S", proc.quick([proc.which("frida-ps") or "frida-ps", "-D", str(config.device)], 20), re.M):
        raise PhaseSkipped("no Frida server answers on the device; set one up with: argus device setup", Skip.TOOL_MISSING)


def need_app(target: Target, config: RunConfig) -> None:
    if target.platform == "android" and not Device.of(target, config).installed():
        raise PhaseSkipped("the app is not installed on the device")


def frida_scripts(platform: str) -> list[str]:
    names = ("common.js", "tls_native.js", "android.js" if platform == "android" else "ios.js")
    return [str(DATA.joinpath("frida", name)) for name in names]


def run_frida(tool: Tool, target: Target, config: RunConfig, watch: int, **options: bool) -> list[dict]:
    """Start the app with the Argus scripts in it and return what they reported."""
    python = frida_python()
    if not python:
        raise ToolError("the Python environment that Frida is installed in was not found")
    work = config.workdir(tool.id)
    out = work / "events.jsonl"
    out.unlink(missing_ok=True)
    job = work / "job.json"
    job.write_text(json.dumps({
        "device": config.device, "app": target.app_id, "seconds": watch, "out": str(out), "options": options,
        "bridge": "Java" if target.platform == "android" else "ObjC", "scripts": frida_scripts(target.platform)}))
    proc.run([python, str(DATA.joinpath("frida_driver.py")), str(job)], watch + 60, log(config, tool))
    events = list(json_lines(out.read_text(encoding="utf-8"))) if out.exists() else []
    if not any(e.get("kind") == "ready" for e in events):
        problems = [str(e.get("value")) for e in events if e.get("kind") in ("script-error", "no-runtime", "detached")]
        raise ToolError(f"the Frida script did not start in the app: {'; '.join(problems)[:300] or 'no reason was given'}")
    return events


# What a script reported: (finding id, title, severity, which values count, MASVS, CWE).
RUNTIME = (
    ("cipher", "runtime-weak-cipher", "Broken or weak cipher used at run time", "medium",
     r"(?i)^(des|desede|rc2|rc4|arcfour|blowfish)\b|^3des", "MASVS-CRYPTO-1", "CWE-327"),
    ("cipher", "runtime-ecb", "AES used in ECB mode at run time", "medium", r"(?i)^aes(/ecb/.*)?$", "MASVS-CRYPTO-1", "CWE-327"),
    ("digest", "runtime-weak-hash", "Weak hash used at run time", "low", r"(?i)^(md2|md4|md5|sha-?1)$", "MASVS-CRYPTO-1", "CWE-328"),
    ("url", "runtime-cleartext", "Unencrypted HTTP used at run time", "medium", r"^http://", "MASVS-NETWORK-1", "CWE-319"),
    ("webview-url", "runtime-webview-cleartext", "Web view loads unencrypted pages", "medium", r"^http://", "MASVS-NETWORK-1", "CWE-319"),
    ("webview-debug", "runtime-webview-debug", "Web view debugging is on", "medium", "", "MASVS-RESILIENCE-2", "CWE-489"),
    ("webview-file-access", "runtime-webview-files", "Web view lets pages read local files", "high", "", "MASVS-PLATFORM-2", "CWE-200"),
    ("webview-bridge", "runtime-webview-bridge", "Web view gives pages access to app code", "low", "", "MASVS-PLATFORM-2", "CWE-749"),
    ("world-accessible-prefs", "runtime-world-prefs", "Preferences created readable by other apps", "high", "", "MASVS-STORAGE-1", "CWE-276"),
    ("world-accessible-file", "runtime-world-file", "File created readable by other apps", "high", "", "MASVS-STORAGE-1", "CWE-276"),
    ("custom-trust-manager", "runtime-trust-manager", "App replaces the system's certificate check", "low", "", "MASVS-NETWORK-1", "CWE-295"),
    ("custom-hostname-verifier", "runtime-hostname-verifier", "App replaces the host name check", "low", "", "MASVS-NETWORK-1", "CWE-297"),
    ("dynamic-code", "runtime-dynamic-code", "App loads code from a file at run time", "low", "", "MASVS-CODE-4", "CWE-494"),
    ("exec", "runtime-exec", "App runs shell commands", "info", "", "MASVS-CODE-4", "CWE-78"),
    ("keychain-accessible", "runtime-keychain", "Keychain item always readable, even while the device is locked", "medium",
     r"^dku?$", "MASVS-STORAGE-1", "CWE-522"),
    ("pasteboard", "runtime-pasteboard", "App writes to the shared pasteboard", "low", "", "MASVS-PLATFORM-1", "CWE-200"),
    ("root-check", "runtime-root-check", "App looks for a rooted or jailbroken device", "info", "", "MASVS-RESILIENCE-1", ""),
    ("pinning", "runtime-pinning", "App pins its server certificates", "info", "", "MASVS-NETWORK-2", ""),
)


def runtime_findings(events: list[dict]) -> list[Finding]:
    out = []
    for kind, ident, title, severity, pattern, masvs, cwe in RUNTIME:
        values = [str(e["value"]) for e in events if e.get("kind") == kind and re.search(pattern, str(e.get("value", "")))]
        if values:
            out.append(Finding(ident, title, severity, evidence=locations(values, 8), masvs=masvs, cwe=cwe))
    return out


class DynamicTool(Tool):
    platforms = ("android", "ios")
    kind = "dynamic"
    tier = "dynamic"


class InstallApp(DynamicTool):
    id = "install-app"
    name = "Install on device"
    platforms = ("android",)
    license = "MIT"
    summary = "Put the app on the device if it is not there yet"
    timeout = 300
    binaries = ("adb",)
    hint = "sudo apt install adb"

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        device = Device.of(target, config)
        if device.installed():
            return self.result(facts={"On device": "was already installed; check that it is this build"})
        output = proc.run([*device.argv, "install", "-g", str(target.path)], timeout, log(config, self), ok=None)
        if not device.installed():
            reason = re.search(r"Failure \[(.+?)\]|INSTALL_\w+", output)
            raise ToolError(f"the device refused the app: {reason.group(0) if reason else output.strip()[-200:]}")
        return self.result(facts={"On device": f"installed by Argus; remove it with: adb uninstall {device.package}"})


class Frida(DynamicTool):
    id = "frida"
    name = "Frida"
    license = "wxWindows Library Licence 3.1"
    url = "https://github.com/frida/frida"
    summary = "Watch cryptography, storage, web views and network calls while you use the app"
    timeout = 180
    binaries = ("frida",)
    latest = "pypi:frida"

    def version(self) -> str | None:
        return proc.quick([self.binary(), "--version"]).strip() or None if self.binary() else None

    def precheck(self, target: Target, config: RunConfig) -> None:
        need_app(target, config)
        need_frida_server(config)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        watch = seconds(config, timeout)
        say(f"  Use the app on the device now. Argus watches it for {watch} seconds.")
        events = run_frida(self, target, config, watch, observe=True, bypass=False)
        hooks = sum(e["kind"] == "hook" for e in events)
        return self.result(findings=runtime_findings(events), facts={"Runtime hooks": str(hooks)},
                           artifacts={"frida": str(config.workdir(self.id) / "events.jsonl")})


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def device_proxy(device: Device, port: int) -> Iterator[None]:
    """Send the device's traffic to this machine, and always put its own setting back."""
    before = device.shell("settings get global http_proxy").strip()
    if not re.fullmatch(r"[\w.-]*:\d+", before):
        before = ":0"  # how Android writes "no proxy"
    device.adb("reverse", f"tcp:{port}", f"tcp:{port}")
    try:
        device.shell(f"settings put global http_proxy 127.0.0.1:{port}")
        yield
    finally:
        device.shell(f"settings put global http_proxy {before}")
        proc.quick([*device.argv, "reverse", "--remove", f"tcp:{port}"])


def traffic_findings(events: list[dict]) -> list[Finding]:
    requests = [e for e in events if e.get("kind") == "request"]

    def where(chosen: list[dict]) -> str:
        return locations([f"{e['method']} {e['scheme']}://{e['host']}{e['path']}" for e in chosen], 8)

    out = []
    plain = [e for e in requests if e["scheme"] == "http"]
    exposed = [e for e in plain if e["authorization"] or e["sensitive_in_body"] or e["sensitive_in_url"]]
    if exposed:
        out.append(Finding("traffic-credentials", "Credentials sent without encryption", "high", evidence=where(exposed),
                           masvs="MASVS-NETWORK-1", cwe="CWE-319"))
    if plain:
        out.append(Finding("traffic-cleartext", "Unencrypted HTTP traffic", "medium", evidence=where(plain),
                           masvs="MASVS-NETWORK-1", cwe="CWE-319"))
    if in_url := [e for e in requests if e["sensitive_in_url"]]:
        names = sorted({n for e in in_url for n in e["sensitive_in_url"]})
        out.append(Finding("traffic-secret-in-url", "Sensitive parameters in the URL", "medium", evidence=where(in_url),
                           description=f"Parameters: {', '.join(names)}. URLs end up in logs.", masvs="MASVS-NETWORK-1", cwe="CWE-598"))
    if cookies := [e for e in events if e.get("kind") == "cookie"]:
        out.append(Finding("traffic-cookie-flags", "Session cookies without protective flags", "low", cwe="CWE-614",
                           evidence=locations([f"{e['host']}: {e['name']} lacks {' and '.join(e['missing'])}" for e in cookies])))
    if refused := sorted({e["host"] for e in events if e.get("kind") == "refused"}):
        out.append(Finding("traffic-refused", "Connections that rejected the interception certificate", "info",
                           evidence=", ".join(refused), masvs="MASVS-NETWORK-2",
                           description="These hosts are pinned in a way the Argus bypass does not cover, or the connection came from another app."))
    return out


class Mitmproxy(DynamicTool):
    id = "mitmproxy"
    name = "mitmproxy"
    platforms = ("android",)
    license = "MIT"
    url = "https://github.com/mitmproxy/mitmproxy"
    summary = "Record the app's traffic, with certificate pinning bypassed through Frida"
    timeout = 240
    binaries = ("mitmdump",)
    latest = "pypi:mitmproxy"

    def precheck(self, target: Target, config: RunConfig) -> None:
        need_app(target, config)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        device, work, port = Device.of(target, config), config.workdir(self.id), free_port()
        traffic, flows = work / "traffic.jsonl", work / "flows.mitm"
        traffic.unlink(missing_ok=True)
        flows.unlink(missing_ok=True)
        watch = seconds(config, timeout)
        argv = [self.binary(), "-q", "--listen-host", "127.0.0.1", "--listen-port", str(port), "-w", str(flows),
                "-s", str(DATA.joinpath("mitm_addon.py"))]
        notes, seen = [], []
        with proc.background(argv, log(config, self), {"ARGUS_TRAFFIC": str(traffic)}) as server:
            wait_for_port(server, port)
            with device_proxy(device, port):
                say(f"  Use the app on the device now. Argus records its traffic for {watch} seconds.")
                try:
                    need_frida_server(config)
                    events = run_frida(self, target, config, watch, observe=False, bypass=True)
                    notes = [e["value"] for e in events if e["kind"] in ("pinning", "flutter-tls")]
                    seen = [e for e in events if e["kind"] in ("custom-trust-manager", "custom-hostname-verifier", "root-check")]
                    bypass = "active"
                    if any(e["kind"] == "flutter-unsupported" for e in events):
                        bypass = "active, but not for this app's Flutter engine"
                except (PhaseSkipped, ToolError) as exc:
                    bypass = f"not active: {exc}"
                    device.launch()
                    time.sleep(watch)
        events = list(json_lines(traffic.read_text(encoding="utf-8"))) if traffic.exists() else []
        findings = traffic_findings(events) + runtime_findings(seen)
        if notes:
            findings.append(Finding("pinning-bypassed", "Certificate pinning was found and bypassed", "info",
                                    evidence=locations(notes, 8), masvs="MASVS-NETWORK-2"))
        hosts = sorted({e["host"] for e in events if e.get("kind") == "request"})
        return self.result(findings=findings, artifacts={"flows": str(flows)}, facts={
            "Hosts contacted": ", ".join(hosts[:40]) or "none seen", "Pinning bypass": bypass})


def wait_for_port(server, port: int, limit: float = 30) -> None:
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if server.poll() is not None:
            raise ToolError("the server stopped while it was starting; see its log")
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            time.sleep(0.3)
    raise ToolError(f"the server did not start within {limit:.0f}s")


class Objection(DynamicTool):
    id = "objection"
    name = "objection"
    license = "GPL-3.0"
    url = "https://github.com/sensepost/objection"
    summary = "List the app's folders, live components and key store entries"
    timeout = 180
    binaries = ("objection",)
    latest = "pypi:objection"
    version_args = ("version",)
    COMMANDS = {
        "android": ("env", "android hooking list activities", "android keystore list"),
        "ios": ("env", "ios keychain dump", "ios cookies get", "ios nsuserdefaults get"),
    }

    def precheck(self, target: Target, config: RunConfig) -> None:
        need_app(target, config)
        need_frida_server(config)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        deadline, work = proc.Deadline(timeout), config.workdir(self.id)
        facts, output, answered = {}, [], False
        attach = ["-n", target.app_id, "-s"]  # never with --no-pause: despite its name it leaves the app stopped
        if target.platform == "android":
            # Attaching to the running app is quicker and survives several commands.
            device = Device.of(target, config)
            device.launch()
            time.sleep(3)
            if pid := device.shell(f"pidof {device.package}").split():
                attach = ["-n", pid[0]]
        for command in self.COMMANDS[target.platform]:
            text = proc.run([self.binary(), "-S", str(config.device), *attach, "run", command],
                            min(deadline.left, 60), log(config, self), ok=None)
            text = re.sub(r"\x1b\[[\d;]*m", "", text)
            answered = answered or "Unloading objection agent" in text and "Traceback" not in text
            output.append(f"$ {command}\n{text}")
            if "activities" in command and (found := re.search(r"Found (\d+) ", text)):
                facts["Activities loaded"] = found.group(1)
        if not answered:
            raise ToolError(f"objection could not attach to the app: {output[0].strip().splitlines()[-1][:200]}")
        path = work / "objection.txt"
        path.write_text("\n".join(output), encoding="utf-8")
        return self.result(facts=facts, artifacts={"objection": str(path)})


class Drozer(DynamicTool):
    id = "drozer"
    name = "Drozer"
    platforms = ("android",)
    license = "BSD-3-Clause"
    url = "https://github.com/WithSecureLabs/drozer"
    summary = "Probe exported components and content providers from another app's point of view"
    timeout = 300
    binaries = ("drozer",)
    latest = "pypi:drozer"
    PORT = 31415

    def precheck(self, target: Target, config: RunConfig) -> None:
        need_app(target, config)
        if not re.search(r"^package:com\.(withsecure|mwr)\.dz\s*$", Device(config).shell("pm list packages"), re.M):
            raise PhaseSkipped("the Drozer agent app is not on the device; get it with: argus device setup --drozer", Skip.TOOL_MISSING)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        device, deadline, port = Device.of(target, config), proc.Deadline(timeout), free_port()
        device.adb("forward", f"tcp:{port}", f"tcp:{self.PORT}")
        output = {}
        try:
            for name, command in (("surface", "app.package.attacksurface"), ("injection", "scanner.provider.injection -a"),
                                  ("traversal", "scanner.provider.traversal -a"), ("uris", "scanner.provider.finduris -a")):
                output[name] = re.sub(r"\x1b\[[\d;]*m", "", proc.run(
                    [self.binary(), "console", "connect", "--server", f"127.0.0.1:{port}", "-c", f"run {command} {device.package}"],
                    min(deadline.left, 120), log(config, self), env={"PYTHONWARNINGS": "ignore"}))
                if re.search(r"There was a problem connecting|ConnectionRefused|Connection reset", output[name]):
                    raise ToolError("the Drozer agent does not answer; open it on the device and switch its server on")
        finally:
            proc.quick([*device.argv, "forward", "--remove", f"tcp:{port}"])
        path = config.workdir(self.id) / "drozer.txt"
        path.write_text("\n\n".join(f"== {k} ==\n{v}" for k, v in output.items()), encoding="utf-8")
        return self.result(findings=self.findings(output), artifacts={"drozer": str(path)}, facts={
            "Reachable by other apps": ", ".join(f"{n} {kind}" for n, kind in re.findall(
                r"(\d+) (activities|broadcast receivers|content providers|services) exported", output["surface"])) or "nothing"})

    @staticmethod
    def findings(output: dict[str, str]) -> list[Finding]:
        def uris(text: str, header: str) -> list[str]:
            block = re.search(rf"{header}:\s*\n((?:\s+\S.*\n?)+)", text)
            return sorted({u.rstrip("/") for u in re.findall(r"content://\S+", block.group(1))}) if block else []

        out = []
        injectable = uris(output["injection"], "Injection in Projection") + uris(output["injection"], "Injection in Selection")
        for ident, title, found, cwe in (
            ("drozer-sql-injection", "Content provider open to SQL injection", injectable, "CWE-89"),
            ("drozer-path-traversal", "Content provider open to path traversal", uris(output["traversal"], "Vulnerable Providers"), "CWE-22"),
        ):
            if found:
                out.append(Finding(ident, title, "high", evidence=locations(found, 10), masvs="MASVS-PLATFORM-1", cwe=cwe))
        if open_uris := uris(output["uris"], "accessible content URIs"):
            out.append(Finding("drozer-open-provider", "Content provider readable by any app", "medium",
                               evidence=locations(open_uris, 10), masvs="MASVS-PLATFORM-1", cwe="CWE-926"))
        return out


class DeviceStorage(DynamicTool):
    id = "device-storage"
    name = "Storage on device"
    platforms = ("android",)
    license = "MIT"
    summary = "Look for credentials in the app's private files and in the system log"
    timeout = 180
    binaries = ("adb",)
    hint = "sudo apt install adb"

    def precheck(self, target: Target, config: RunConfig) -> None:
        need_app(target, config)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        device, work, deadline = Device.of(target, config), config.workdir(self.id), proc.Deadline(timeout)
        folder = f"/data/data/{device.package}"
        root = device.as_root("id")
        if root is None and "uid=" not in device.shell(f"run-as {device.package} id"):
            raise PhaseSkipped("reading the app's files needs root, or an app built as debuggable")

        def inside(command: str) -> str:
            return device.as_root(command) if root else f"run-as {device.package} {command}"

        archive = work / "data.tar"
        device.save_output(inside(f"tar -cf - -C {folder} ."), archive, deadline.left, COPY_LIMIT)
        hits, count = [], 0
        try:
            with tarfile.open(archive, "r|") as tar:
                for member in tar:
                    count += member.isfile()
                    if member.isfile() and member.size <= secrets.FILE_LIMIT and "/cache/" not in member.name:
                        data = tar.extractfile(member).read()
                        hits += [(*h[:4], f"{folder}/{member.name.removeprefix('./')}") for h in secrets.scan_bytes(member.name, data)]
        except tarfile.TarError as exc:
            if not count:
                raise ToolError(f"the app's files could not be copied: {exc}") from exc
        logs = device.shell(f"logcat -d | grep -F {device.package}", min(deadline.left, 30))
        (work / "logcat.txt").write_text(logs, encoding="utf-8")
        hits += [(*h[:4], "system log") for h in secrets.scan_bytes("logcat.txt", logs.encode())]
        findings = [Finding(f"storage-{rule}", f"{title} stored in clear text" if at != "system log" else f"{title} written to the system log",
                            "medium" if severity in ("critical", "high", "medium") else "low", evidence=value, location=at, secret=True,
                            masvs="MASVS-STORAGE-1" if at != "system log" else "MASVS-STORAGE-2",
                            cwe="CWE-312" if at != "system log" else "CWE-532")
                    for rule, title, severity, value, at in dict.fromkeys(hits)][:100]
        shared = [p for p in device.shell(inside(f"find {folder} -type f -perm -004")).splitlines() if p.startswith(folder)]
        if shared:
            findings.append(Finding("storage-world-readable", "Private files marked readable by every app", "low",
                                    evidence=locations(shared), masvs="MASVS-STORAGE-1", cwe="CWE-276",
                                    description="Android 7 and later still keep other apps out of the folder itself."))
        return self.result(findings=findings, facts={"Files in private storage": str(count)}, artifacts={"app_data": str(archive)})


class Rms(DynamicTool):
    id = "rms"
    name = "RMS"
    license = "GPL-3.0"
    url = "https://github.com/m0bilesecurity/RMS-Runtime-Mobile-Security"
    latest = "npm:rms-runtime-mobile-security"
    summary = "Open the Runtime Mobile Security web interface and wait while you explore by hand"
    timeout = 900
    binaries = ("rms",)
    opt_in = True

    def precheck(self, target: Target, config: RunConfig) -> None:
        need_frida_server(config)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        port, watch = free_port(), max(1, timeout - 10)
        env = {"NODE_OPTIONS": f"--require {shutil.copy(DATA.joinpath('loopback.js'), config.workdir(self.id))}"}
        with proc.background([self.binary(), "--port", str(port)], log(config, self), env) as server:
            wait_for_port(server, port)
            say(f"  RMS is at http://127.0.0.1:{port} for {watch // 60 or 1} minutes. Package: {target.app_id}")
            end = time.monotonic() + watch
            while time.monotonic() < end and server.poll() is None:
                time.sleep(0.5)
        return self.result(reason="interactive; anything found there is not in this report")


DYNAMIC = (InstallApp, Frida, Mitmproxy, Objection, Drozer, DeviceStorage, Rms)
