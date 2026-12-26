"""Install the latest release of each tool into ~/.local/share/argus. Nothing here needs root.

Every tool is separate: one that cannot be installed is reported with its reason and the rest continue.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from . import proc, versions
from .ui import paint, say

ARM = platform.machine() in ("aarch64", "arm64")
GITHUB = "https://github.com"


class InstallError(Exception):
    pass


def opt(name: str = "") -> Path:
    return proc.tools_home() / "opt" / name


def run(*argv: object, timeout: int = 1200, cwd: Path | None = None) -> str:
    try:
        done = subprocess.run([str(a) for a in argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=timeout, cwd=cwd, text=True, errors="replace",
                              env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "PIP_DISABLE_PIP_VERSION_CHECK": "1"})
    except FileNotFoundError as exc:
        raise InstallError(f"{argv[0]} is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise InstallError(f"{Path(str(argv[0])).name} took longer than {timeout}s") from exc
    if done.returncode:
        lines = [ln for ln in done.stdout.strip().splitlines() if ln.strip()]
        raise InstallError(f"{Path(str(argv[0])).name} failed: {(lines or ['no output'])[-1][:300]}")
    return done.stdout


def need(*names: str, hint: str) -> str:
    path = proc.which(*names)
    if not path:
        raise InstallError(f"{' or '.join(names)} is missing; {hint}")
    return path


def download(url: str, dest: Path) -> Path:
    request = urllib.request.Request(url, headers={"User-Agent": "argus-mobile"})
    try:
        with urllib.request.urlopen(request, timeout=60) as reply, dest.open("wb") as fh:
            shutil.copyfileobj(reply, fh)
    except (urllib.error.URLError, OSError) as exc:
        raise InstallError(f"could not download {url}: {exc}") from exc
    return dest


def unpack(archive: Path, dest: Path) -> None:
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                out = Path(zf.extract(info, dest))
                if (mode := info.external_attr >> 16 & 0o777) and out.is_file():
                    out.chmod(mode)
    else:
        with tarfile.open(archive) as tf:
            tf.extractall(dest, filter="data")


def fetch(url: str, name: str) -> Path:
    """Download and unpack into opt/<name>, replacing the old copy only once the new one is complete."""
    opt().mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=opt()) as tmp:
        file = download(url, Path(tmp) / "download")
        fresh = Path(tmp) / "new"
        fresh.mkdir()
        if url.endswith(".jar"):
            shutil.move(file, fresh / f"{name}.jar")
        elif url.endswith(".deb"):
            run(need("dpkg-deb", hint="this needs a Debian-based system"), "-x", file, fresh)
        else:
            unpack(file, fresh)
        shutil.rmtree(opt(name), ignore_errors=True)
        fresh.rename(opt(name))
    return opt(name)


def fetch_file(url: str, name: str) -> Path:
    """Download one file into opt/downloads unless it is there already."""
    dest = opt("downloads") / url.rsplit("/", 2)[-2] / name
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        download(url, dest.with_suffix(".part")).rename(dest)
    return dest


def find(folder: Path, name: str) -> Path:
    match = next((p for p in sorted(folder.rglob(name)) if p.is_file()), None)
    if not match:
        raise InstallError(f"{name} is not in the download")
    return match


def wrapper(name: str, script: str) -> None:
    """Write bin/<name>. A symlink would be shorter, but many launchers look beside themselves."""
    path = proc.tools_home() / "bin" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    path.write_text(f"#!/bin/sh\n{script}\n")
    path.chmod(0o755)


def launch(name: str, target: Path) -> None:
    wrapper(name, f'exec "{target}" "$@"')


def github(repo: str) -> tuple[str, str]:
    """(tag, bare version) of the latest release."""
    tag = versions.latest(f"github:{repo}")
    if not tag:
        raise InstallError(f"could not look up the latest release of {repo.partition('@')[0]}")
    return tag, re.sub(r"^\D*(?=\d)", "", tag)


def clone(repo: str, name: str) -> Path:
    git = need("git", hint="sudo apt install git")
    opt().mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=opt()) as tmp:
        fresh = Path(tmp) / "new"
        run(git, "clone", "-q", "--depth", "1", f"{GITHUB}/{repo}", fresh)
        shutil.rmtree(opt(name), ignore_errors=True)
        fresh.rename(opt(name))
    return opt(name)


def venv(name: str, *packages: str, commands: tuple[str, ...] = ()) -> Path:
    """Give a Python tool its own environment, so tools cannot break each other's dependencies."""
    folder = proc.tools_home() / "venvs" / name
    if not (folder / "bin" / "pip").exists():
        shutil.rmtree(folder, ignore_errors=True)
        try:
            run(sys.executable, "-m", "venv", folder)
        except InstallError as exc:
            shutil.rmtree(folder, ignore_errors=True)
            raise InstallError(f"{exc} (sudo apt install python3-venv)") from exc
    run(folder / "bin" / "pip", "install", "-q", "--upgrade", *packages)
    for command in commands:
        launch(command, folder / "bin" / command)
    return folder


def pip_version(folder: Path, package: str) -> str:
    code = f"import importlib.metadata as m; print(m.version({package!r}))"
    return run(folder / "bin" / "python", "-c", code).strip().splitlines()[-1]


def java(*majors: int) -> Path:
    """A JDK of one of these major versions, preferring one that is already installed."""
    for major in majors:
        for home in sorted([*Path("/usr/lib/jvm").glob(f"*{major}*"), *opt().glob(f"jdk{major}/*")]):
            if (home / "bin" / "java").exists() and re.search(rf'version "{major}[."]', proc.quick([str(home / "bin/java"), "-version"])):
                return home
    major = majors[0]
    tag, _ = github(f"adoptium/temurin{major}-binaries")
    build = tag.removeprefix("jdk-").replace("+", "_")
    arch = "aarch64" if ARM else "x64"
    url = (f"{GITHUB}/adoptium/temurin{major}-binaries/releases/download/{tag.replace('+', '%2B')}/"
           f"OpenJDK{major}U-jdk_{arch}_linux_hotspot_{build}.tar.gz")
    return find(fetch(url, f"jdk{major}"), "java").parent.parent


# -- recipes: each returns the version it installed ---------------------------------------------------


def apktool() -> str:
    need("java", hint="sudo apt install default-jre-headless")
    tag, v = github("iBotPeaches/Apktool")
    folder = fetch(f"{GITHUB}/iBotPeaches/Apktool/releases/download/{tag}/apktool_{v}.jar", "apktool")
    wrapper("apktool", f'exec java -jar "{folder}/apktool.jar" "$@"')
    return v


def jadx() -> str:
    need("java", hint="sudo apt install default-jre-headless")
    tag, v = github("skylot/jadx")
    folder = fetch(f"{GITHUB}/skylot/jadx/releases/download/{tag}/jadx-{v}.zip", "jadx")
    launcher = find(folder, "jadx")
    launcher.chmod(0o755)
    launch("jadx", launcher)
    return v


def radare2() -> str:
    tag, v = github("radareorg/radare2")
    folder = fetch(f"{GITHUB}/radareorg/radare2/releases/download/{tag}/radare2_{v}_{'arm64' if ARM else 'amd64'}.deb", "radare2")
    libs = find(folder, "libr_core.so*").parent
    for name in ("rabin2", "radare2", "r2"):
        wrapper(name, f'LD_LIBRARY_PATH="{libs}${{LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}}" exec "{folder}/usr/bin/{name}" "$@"')
    return v


def trufflehog() -> str:
    tag, v = github("trufflesecurity/trufflehog")
    arch = "arm64" if ARM else "amd64"
    folder = fetch(f"{GITHUB}/trufflesecurity/trufflehog/releases/download/{tag}/trufflehog_{v}_linux_{arch}.tar.gz", "trufflehog")
    launch("trufflehog", find(folder, "trufflehog"))
    return v


def ipsw() -> str:
    tag, v = github("blacktop/ipsw@v3.")
    arch = "arm64" if ARM else "x86_64"
    folder = fetch(f"{GITHUB}/blacktop/ipsw/releases/download/{tag}/ipsw_{v}_linux_{arch}.tar.gz", "ipsw")
    launch("ipsw", find(folder, "ipsw"))
    return v


def rcodesign() -> str:
    out = run(need("git", hint="sudo apt install git"), "ls-remote", "--tags", "--refs", f"{GITHUB}/indygreg/apple-platform-rs")
    tags = re.findall(r"refs/tags/apple-codesign/(\S+)", out)
    if not tags:
        raise InstallError("no apple-codesign release was found")
    v = versions.newest_tag(tags)
    name = f"apple-codesign-{v}-{'aarch64' if ARM else 'x86_64'}-unknown-linux-musl.tar.gz"
    folder = fetch(f"{GITHUB}/indygreg/apple-platform-rs/releases/download/apple-codesign%2F{v}/{name}", "rcodesign")
    launch("rcodesign", find(folder, "rcodesign"))
    return v


def quark() -> str:
    folder = venv("quark", "quark-engine", commands=("quark", "freshquark"))
    run(folder / "bin" / "freshquark")
    return pip_version(folder, "quark-engine")


def apkid() -> str:
    return pip_version(venv("apkid", "apkid", "setuptools", commands=("apkid",)), "apkid")


def mobsfscan() -> str:
    folder = venv("mobsfscan", "mobsfscan", "semgrep")
    # semgrep is found through PATH; keep it private to this tool.
    wrapper("mobsfscan", f'PATH="{folder}/bin:$PATH" exec "{folder}/bin/mobsfscan" "$@"')
    return pip_version(folder, "mobsfscan")


def frida() -> str:
    names = ("frida", "frida-ps", "frida-ls-devices", "frida-trace", "objection", "mitmproxy", "mitmdump", "mitmweb")
    folder = venv("frida", "frida-tools", "objection", "mitmproxy", commands=names)
    if sys.version_info < (3, 11):
        # objection 1.12.5 accepts Python 3.10 but imports tomllib, which arrived in 3.11. tomli is the same code.
        run(folder / "bin" / "pip", "install", "-q", "tomli")
        site = next((folder / "lib").glob("python3*/site-packages"))
        (site / "tomllib.py").write_text("from tomli import TOMLDecodeError, load, loads  # noqa: F401\n")
    for command in ("frida", "objection", "mitmdump"):
        if "Traceback" in (text := proc.quick([str(folder / "bin" / command), "--help"], 60)):
            raise InstallError(f"{command} does not start: {text.strip().splitlines()[-1]}")
    return pip_version(folder, "frida-tools")


def drozer() -> str:
    return pip_version(venv("drozer", "drozer", commands=("drozer",)), "drozer")


def mariana_trench() -> str:
    folder = venv("mariana-trench", "mariana-trench", "packaging")
    wrapper("mariana-trench", f'PATH="{folder}/bin:$PATH" exec "{folder}/bin/mariana-trench" "$@"')
    if not (jar := opt("android-platform")).exists():
        # The analysis needs the signatures of the Android SDK's own classes.
        say("    Fetching the Android SDK platform from Google; its terms are at developer.android.com/studio/terms")
        fetch("https://dl.google.com/android/repository/platform-35_r02.zip", jar.name)
    return pip_version(folder, "mariana-trench")


def apkhunt() -> str:
    need("java", hint="sudo apt install default-jre-headless")
    folder = clone("Cyber-Buddy/APKHunt", "apkhunt")
    env = venv("apkhunt", "-r", str(folder / "requirements.txt"))
    driver = folder / "argus_driver.py"
    driver.write_text(resources.files("argus_mobile").joinpath("data/apkhunt_driver.py").read_text())
    wrapper("apkhunt", f'exec "{env}/bin/python" "{driver}" "{folder}" "$@"')
    match = re.search(r"\d+\.\d+\.\d+", (folder / "CHANGELOG.md").read_text(errors="replace"))
    return match.group(0) if match else "unknown"


def stacoan() -> str:
    need("java", hint="sudo apt install default-jre-headless")
    clone("vincentcox/StaCoAn", "stacoan")
    # Python 3.13 removed the cgi module StaCoAn still imports; legacy-cgi brings it back.
    env = venv("stacoan", "yattag", "colorama", *(["legacy-cgi"] if sys.version_info >= (3, 13) else []))
    wrapper("stacoan", f'exec "{env}/bin/python" stacoan.py "$@"')
    return "0.90"


def docker() -> str:
    path = need("docker", hint="sudo apt install docker.io")
    try:
        run(path, "info", timeout=30)
    except InstallError as exc:
        raise InstallError("Docker is installed but you cannot use it; start it, or add yourself to the docker group") from exc
    return path


# --init lets the container stop at once when Argus reaches a time limit; --network none keeps it local.
CONTAINER = 'work=$1; shift\nexec docker run --rm --init --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$work:/work"'


def androbugs() -> str:
    path = docker()
    folder = clone("AndroBugs/AndroBugs_Framework", "androbugs")
    run(path, "pull", "-q", "python:2.7-slim")
    wrapper("androbugs", f'{CONTAINER} -v "{folder}:/androbugs:ro" -w /tmp python:2.7-slim python -B /androbugs/androbugs.py "$@"')
    return "1.0.0"


def ohmyg0sh() -> str:
    run(docker(), "pull", "-q", "mathtechstudio/ohmyg0sh:latest")
    wrapper("ohmyg0sh", f'{CONTAINER} mathtechstudio/ohmyg0sh:latest "$@"')
    return "latest"


def mobsf() -> str:
    run(docker(), "pull", "-q", "opensecurity/mobile-security-framework-mobsf:latest")
    say("    Start it with: argus mobsf start")
    return "latest"


def ghidra() -> str:
    home = java(25, 21)
    try:
        data = json.loads(versions._open("https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest")[1])
        url = next(a["browser_download_url"] for a in data["assets"] if a["name"].endswith(".zip"))
    except (urllib.error.URLError, OSError, ValueError, KeyError, StopIteration) as exc:
        raise InstallError(f"could not look up the Ghidra download: {exc}. Install it by hand and set GHIDRA_HOME") from exc
    script = find(fetch(url, "ghidra"), "analyzeHeadless")
    script.chmod(0o755)
    wrapper("analyzeHeadless", f'JAVA_HOME="{home}" exec "{script}" "$@"')
    return re.search(r"ghidra_([\d.]+)", url).group(1)


def appshark() -> str:
    home = java(11)
    tag, v = github("bytedance/appshark")
    rules = clone("bytedance/appshark", "appshark-rules")
    folder = fetch(f"{GITHUB}/bytedance/appshark/releases/download/{tag}/AppShark-{v}-all.jar", "appshark")
    wrapper("appshark", f'cd "{rules}" && exec "{home}/bin/java" -jar "{folder}/appshark.jar" "$@"')
    return v


def _npm(package: str, name: str, command: str) -> str:
    npm = need("npm", hint="sudo apt install nodejs npm")
    folder = opt(name)
    folder.mkdir(parents=True, exist_ok=True)
    run(npm, "install", "--silent", "--no-fund", "--no-audit", "--prefix", folder, f"{package}@latest")
    launch(command, folder / "node_modules" / ".bin" / command)
    return json.loads((folder / "node_modules" / package / "package.json").read_text())["version"]


def rms() -> str:
    return _npm("rms-runtime-mobile-security", "rms", "rms")


def bagbak() -> str:
    return _npm("bagbak", "bagbak", "bagbak")


@dataclass(frozen=True)
class Recipe:
    group: str
    install: Callable[[], str]
    source: str = ""  # where to look up the latest version
    command: str = ""  # file in bin/ that shows it is installed


RECIPES = {
    "apktool": Recipe("core", apktool, "github:iBotPeaches/Apktool", "apktool"),
    "jadx": Recipe("core", jadx, "github:skylot/jadx", "jadx"),
    "radare2": Recipe("core", radare2, "github:radareorg/radare2", "rabin2"),
    "apkid": Recipe("core", apkid, "pypi:apkid", "apkid"),
    "quark": Recipe("core", quark, "pypi:quark-engine", "quark"),
    "mobsfscan": Recipe("core", mobsfscan, "pypi:mobsfscan", "mobsfscan"),
    "trufflehog": Recipe("core", trufflehog, "github:trufflesecurity/trufflehog", "trufflehog"),
    "ipsw": Recipe("core", ipsw, "github:blacktop/ipsw@v3.", "ipsw"),
    "rcodesign": Recipe("core", rcodesign, "", "rcodesign"),
    "apkhunt": Recipe("core", apkhunt, "github:Cyber-Buddy/APKHunt", "apkhunt"),
    "stacoan": Recipe("core", stacoan, "", "stacoan"),
    "mobsf": Recipe("docker", mobsf),
    "ohmyg0sh": Recipe("docker", ohmyg0sh, "", "ohmyg0sh"),
    "androbugs": Recipe("docker", androbugs, "", "androbugs"),
    "frida": Recipe("dynamic", frida, "pypi:frida-tools", "frida"),
    "drozer": Recipe("dynamic", drozer, "pypi:drozer", "drozer"),
    "rms": Recipe("dynamic", rms, "", "rms"),
    "bagbak": Recipe("dynamic", bagbak, "", "bagbak"),
    "ghidra": Recipe("advanced", ghidra, "", "analyzeHeadless"),
    "appshark": Recipe("advanced", appshark, "github:bytedance/appshark", "appshark"),
    "mariana-trench": Recipe("advanced", mariana_trench, "pypi:mariana-trench", "mariana-trench"),
}
ALIASES = {"objection": "frida", "mitmproxy": "frida"}
GROUPS = ("core", "docker", "dynamic", "advanced")


def _state_file() -> Path:
    return proc.tools_home() / "installed.json"


def installed() -> dict[str, str]:
    try:
        return json.loads(_state_file().read_text())
    except (OSError, ValueError):
        return {}


def select(names: list[str]) -> list[str]:
    chosen: list[str] = []
    for name in names or ["core"]:
        name = ALIASES.get(name, name)
        if name == "all":
            chosen += RECIPES
        elif name in GROUPS:
            chosen += [k for k, r in RECIPES.items() if r.group == name]
        elif name in RECIPES:
            chosen.append(name)
        else:
            raise InstallError(f"nothing called {name}; choose from {', '.join([*GROUPS, 'all', *RECIPES])}")
    return list(dict.fromkeys(chosen))


def present(name: str, state: dict[str, str]) -> bool:
    recipe = RECIPES[name]
    return name in state and (not recipe.command or (proc.tools_home() / "bin" / recipe.command).exists())


def install(names: list[str], update: bool = False, dry_run: bool = False) -> dict[str, str]:
    """Install what is missing. Returns the tools that failed, with the reason."""
    failed: dict[str, str] = {}
    state = installed()
    for name in select(names):
        recipe = RECIPES[name]
        have = state.get(name) if present(name, state) else None
        if have:
            newest = versions.latest(recipe.source) if update and recipe.source else None
            if not update or (recipe.source and not (newest and versions.key(have) < versions.key(newest))):
                note = "latest version unknown, left alone" if update and recipe.source and not newest else "already installed"
                say(f"  {paint('ok', 'green'):<6} {name} {have} ({note})")
                continue
        if dry_run:
            say(f"  would {'update' if have else 'install'} {name}")
            continue
        say(f"  ...    {name}")
        try:
            state[name] = recipe.install()
        except (InstallError, OSError, ValueError, tarfile.TarError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
            failed[name] = str(exc)
            say(f"  {paint('failed', 'red')} {name}: {exc}")
            continue
        _state_file().parent.mkdir(parents=True, exist_ok=True)
        _state_file().write_text(json.dumps(state, indent=1))
        say(f"  {paint('ok', 'green'):<6} {name} {state[name]}")
    return failed
