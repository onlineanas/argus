"""`argus doctor`: find what stops Argus or one of its tools from working, say how to fix it, and repair what it can."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from . import hints, installer, proc, settings
from .tools import registry
from .tools.base import Tool

NO_START = {"rms", "ghidra", "ida", "apkhunt", "appshark", "ohmyg0sh", "androbugs", "bagbak"}  # no harmless way to ask for a version


@dataclass
class Result:
    level: str  # good, info, warn or bad
    name: str
    text: str
    fix: str = ""
    repair: str = ""  # tool that `--fix` installs again


def _output(*argv: str, seconds: float = 30) -> tuple[int, str]:
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=seconds)
        return done.returncode, done.stdout.decode("utf-8", "replace")
    except FileNotFoundError:
        return 127, f"{argv[0]}: not found"
    except (OSError, subprocess.SubprocessError) as exc:
        return 126, str(exc)


def check_python() -> Result:
    version = f"Python {hints.PYTHON} at {sys.executable}"
    if sys.version_info < (3, 10):
        return Result("bad", "Python", f"{version} is too old", "install Python 3.10 or newer, then run the install script again")
    return Result("good", "Python", version)


def check_venv() -> Result:
    with tempfile.TemporaryDirectory() as folder:
        code, text = _output(sys.executable, "-m", "venv", folder, seconds=120)
        if code:
            fix = hints.advice(text) or "run: sudo apt install python3-venv"
            return Result("bad", "Python environments", text.strip().splitlines()[-1][:200] if text.strip() else "cannot be made", fix)
        code, text = _output(str(Path(folder) / "bin" / "python"), "-m", "pip", "--version")
        if code:
            return Result("bad", "pip", "does not start in a new environment", "run: sudo apt install python3-venv python3-pip")
    return Result("good", "Python environments", text.split(" from ")[0].strip() + " works")


def check_storage() -> list[Result]:
    home = proc.tools_home()
    results = []
    try:
        home.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=home):
            pass
    except OSError as exc:
        fix = f"make it yours: sudo chown -R $USER {home}, or set ARGUS_HOME to another folder"
        return [Result("bad", "Tools folder", f"{home}: {exc.strerror}", fix)]
    free = shutil.disk_usage(home).free / 1e9
    results.append(Result("good" if free > 3 else "warn", "Disk space", f"{free:.1f} GB free at {home}",
                          "" if free > 3 else "the tools need about 3 GB, and MobSF 2 GB more"))
    return results


def check_programs() -> list[Result]:
    results = []
    for name, why, fix in (
        ("git", "fetches some tools and finds releases", "sudo apt install git"),
        ("java", "JADX, Apktool and others need it", "sudo apt install default-jre-headless"),
        ("adb", "device phases need it", "sudo apt install adb"),
        ("apksigner", "checks signatures", "sudo apt install apksigner"),
        ("npm", "RMS and bagbak need it", "sudo apt install nodejs npm"),
        ("docker", "MobSF, ohmyg0sh and AndroBugs need it", "sudo apt install docker.io"),
    ):
        path = proc.which(name)
        if not path:
            results.append(Result("warn" if name in ("git", "java") else "info", name, f"not installed; {why}", fix))
            continue
        code, text = _output(path, "-version" if name == "java" else "--version")
        lines = [ln for ln in text.strip().splitlines() if "JAVA_" not in ln] or [""]
        results.append(Result("good", name, lines[0][:100]) if not code else
                       Result("bad", name, lines[-1][:200], hints.advice(text) or f"install it again: {fix}"))
        if name == "java" and not code and (major := re.search(r'version "(?:1\.)?(\d+)', text)) and int(major[1]) < 11:
            results[-1] = Result("bad", "java", f"version {major[1]} is too old for JADX and Apktool", "sudo apt install default-jre-headless")
        if name == "docker" and not code:
            code, text = _output(path, "info")
            if code:
                results[-1] = Result("warn", "docker", "installed, but it cannot be used",
                                     hints.advice(text) or "start it with: sudo systemctl start docker")
    return results


def check_tool(tool: Tool) -> Result | None:
    """Whether an installed tool really starts. None for one that is not installed."""
    recipe = installer.ALIASES.get(tool.id, tool.id)
    managed = recipe in installer.installed()
    repair = recipe if managed else ""
    if managed and not installer.present(recipe, installer.installed()):
        return Result("bad", tool.name, "is damaged, or its Python was removed by a system upgrade", hints.REPAIR, repair)
    if not tool.binaries or not tool.is_installed():
        return None
    if tool.id in NO_START:
        return Result("good", tool.name, tool.version() or "installed")
    code, text = _output(tool.binary(), *tool.version_args, seconds=60)
    crashed = "Traceback (most recent call last)" in text or code in (126, 127) or "UnsupportedClassVersion" in text
    if crashed:
        last = (text.strip().splitlines() or ["it does not start"])[-1][:200]
        return Result("bad", tool.name, last, hints.advice(text) or hints.REPAIR, repair)
    return Result("good", tool.name, tool.version() or "starts")


def check_network() -> list[Result]:
    def reach(item: tuple[str, str]) -> Result:
        name, url = item
        try:
            urllib.request.urlopen(urllib.request.Request(url, method="HEAD", headers={"User-Agent": "argus-mobile"}), timeout=10).close()
        except urllib.error.HTTPError as exc:
            if exc.code >= 500 or exc.code == 407:
                return Result("warn", name, f"answers with error {exc.code}", "check your proxy, or try again later")
        except (OSError, ValueError) as exc:
            return Result("warn", name, f"cannot be reached: {exc}",
                          hints.advice(str(exc)) or "installing and updating need it; scans do not")
        return Result("good", name, "can be reached")

    with ThreadPoolExecutor(3) as pool:
        return list(pool.map(reach, (("GitHub", "https://github.com"), ("PyPI", "https://pypi.org/simple/pip/"),
                                     ("npm", "https://registry.npmjs.org/bagbak"))))


def check_setup() -> list[Result]:
    results = []
    path = settings.config_path()
    try:
        settings.load()
        if path.exists() and path.stat().st_mode & 0o077:
            results.append(Result("warn", "Settings", f"other users can read {path}, which can hold API keys", f"chmod 600 {path}"))
        else:
            results.append(Result("good", "Settings", str(path) if path.exists() else "none yet; the defaults apply"))
    except settings.ConfigError as exc:
        results.append(Result("bad", "Settings", str(exc), "correct or delete that file"))
    if os.environ.get("SUDO_USER") and os.geteuid() == 0:
        results.append(Result("warn", "User", "started with sudo, so root's own tools and settings are used", "run argus without sudo"))
    return results


def examine(offline: bool = False) -> list[Result]:
    results = [check_python(), check_venv(), *check_storage(), *check_setup(), *check_programs()]
    if not offline:
        results += check_network()
    with ThreadPoolExecutor(4) as pool:
        results += [r for r in pool.map(check_tool, registry()) if r]
    return results


def repair(results: list[Result]) -> dict[str, str]:
    """Install the broken tools again. System packages are left to the user, because they need sudo."""
    names = list(dict.fromkeys(r.repair for r in results if r.level == "bad" and r.repair))
    return installer.install(names, force=True) if names else {}
