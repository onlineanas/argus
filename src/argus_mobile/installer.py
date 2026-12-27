"""Install the latest release of each tool into ~/.local/share/argus. Nothing here needs root.

Every tool is separate: one that cannot be installed is reported with its reason and the rest continue.
"""

from __future__ import annotations

import contextlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from importlib import metadata, resources
from pathlib import Path

from . import __version__, hints, proc, versions
from .ui import bad, good, info, say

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
                              env={**os.environ, "PIP_DISABLE_PIP_VERSION_CHECK": "1"})
    except FileNotFoundError as exc:
        raise InstallError(f"{argv[0]} is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise InstallError(f"{Path(str(argv[0])).name} took longer than {timeout}s") from exc
    if done.returncode:
        lines = [ln for ln in done.stdout.strip().splitlines() if ln.strip()]
        # pip puts the cause first and a general remark last.
        cause = next((ln for ln in reversed(lines) if re.match(r"\s*(ERROR|fatal|error):", ln)), (lines or ["no output"])[-1])
        raise InstallError(hints.with_advice(f"{Path(str(argv[0])).name} failed: {cause.strip()[:300]}", done.stdout[-20000:]))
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
        raise InstallError(hints.with_advice(f"could not download {url}: {exc}")) from exc
    return dest


def unpack(archive: Path, dest: Path) -> None:
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            for member in zf.infolist():
                out = Path(zf.extract(member, dest))
                if (mode := member.external_attr >> 16 & 0o777) and out.is_file():
                    out.chmod(mode)
    else:
        with tarfile.open(archive) as tf:
            if sys.version_info >= (3, 12):
                tf.extractall(dest, filter="data")
            else:  # older ones have no filter, or one that refuses harmless links such as bin/npm -> ../lib/npm
                root = dest.resolve()
                for member in tf.getmembers():
                    link = Path(member.name).parent / member.linkname if member.issym() else Path(member.linkname)
                    if not all((root / p).resolve().is_relative_to(root) for p in (member.name, link)) or member.isdev():
                        raise InstallError(f"{archive.name} contains an unsafe path: {member.name}")
                    tf.extract(member, dest)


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


def source(repo: str, name: str) -> Path:
    """A project that is used from its source code, without needing git."""
    top = next(p for p in fetch(f"{GITHUB}/{repo}/archive/HEAD.tar.gz", f"{name}.new").iterdir() if p.is_dir())
    shutil.rmtree(opt(name), ignore_errors=True)
    top.rename(opt(name))
    shutil.rmtree(opt(f"{name}.new"), ignore_errors=True)
    return opt(name)


def pythons() -> list[str]:
    """This Python first, then others on the system that a tool may still support."""
    others = [found for minor in range(14, 9, -1) if minor != sys.version_info[1] and (found := shutil.which(f"python3.{minor}"))]
    return [sys.executable, *others]


def venv(name: str, *packages: str, commands: tuple[str, ...] = ()) -> Path:
    """Give a Python tool its own environment, so tools cannot break each other's dependencies."""
    folder = proc.tools_home() / "venvs" / name
    # After a system upgrade the Python an environment was made with can be gone.
    works = (folder / "bin" / "pip").exists() and (folder / "bin" / "python").exists()
    for number, python in enumerate(pythons()):
        try:
            if number or not works:
                shutil.rmtree(folder, ignore_errors=True)
                run(python, "-m", "venv", folder)
            run(folder / "bin" / "pip", "install", "-q", "--retries", "5", "--timeout", "60", "--upgrade", *packages)
            break
        except InstallError as exc:
            # Only a Python that is too new or too old is worth trying again with another one.
            if number == 0:
                first = exc
            if not re.search(r"supports Python|has to be compiled", str(exc if number == 0 else first)) or number == len(pythons()) - 1:
                shutil.rmtree(folder, ignore_errors=True)
                raise first from None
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


def node(least: int = 18) -> Path | None:
    """The folder of a Node.js that is new enough, or None when the system's own is. Ubuntu 22.04 still ships Node 12."""
    def major(program: str) -> int:
        match = re.match(r"v(\d+)\.", proc.quick([program, "--version"]))
        return int(match.group(1)) if match else 0

    if (path := proc.which("node", "nodejs")) and proc.which("npm") and major(path) >= least:
        return None
    for old in sorted(opt("node").glob("*/bin/node")):
        if major(str(old)) >= least:
            return old.parent
    try:
        releases = json.loads(versions._open("https://nodejs.org/dist/index.json")[1])
        tag = next(r["version"] for r in releases if r["lts"])
    except (urllib.error.URLError, OSError, ValueError, KeyError, StopIteration) as exc:
        raise InstallError(f"Node.js {least} or newer is needed, and nodejs.org could not be read: {exc}") from exc
    say(f"    The system's Node.js is too old, so {tag} is installed beside it")
    folder = fetch(f"https://nodejs.org/dist/{tag}/node-{tag}-linux-{'arm64' if ARM else 'x64'}.tar.gz", "node")
    return next(folder.glob("*/bin/node")).parent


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


def glibc() -> tuple[int, int]:
    """The C library's version. Programs built for a newer one do not start."""
    try:
        return tuple(map(int, os.confstr("CS_GNU_LIBC_VERSION").split()[-1].split(".")[:2]))  # type: ignore[return-value]
    except (AttributeError, OSError, ValueError):
        return 99, 0


# The last radare2 that starts on older systems, by the C library it needs.
NEW_SEMGREP = (2, 34)
OLD_RADARE2 = (((2, 35), ""), ((2, 29), "5.9.8"), ((0, 0), "5.7.8"))


def held() -> frozenset[str]:
    """Tools whose newest release does not start on this older system, so an older one is kept."""
    return frozenset((*(["radare2"] if old_radare2() else []), *(["mobsfscan"] if glibc() < NEW_SEMGREP else [])))


def old_radare2() -> str:
    """Empty where the newest one works, from Ubuntu 22.04 and Debian 12 on."""
    return next(version for least, version in OLD_RADARE2 if glibc() >= least)


def radare2() -> str:
    tag, v = (old_radare2(),) * 2 if old_radare2() else github("radareorg/radare2")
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
    prefix = "apple-codesign/"
    try:
        v = versions.newest_tag(t.removeprefix(prefix) for t in versions.github_tags("indygreg/apple-platform-rs") if t.startswith(prefix))
    except (OSError, ValueError) as exc:
        raise InstallError(f"no apple-codesign release was found: {exc}") from None
    name = f"apple-codesign-{v}-{'aarch64' if ARM else 'x86_64'}-unknown-linux-musl.tar.gz"
    folder = fetch(f"{GITHUB}/indygreg/apple-platform-rs/releases/download/apple-codesign%2F{v}/{name}", "rcodesign")
    launch("rcodesign", find(folder, "rcodesign"))
    return v


def quark() -> str:
    folder = venv("quark", "quark-engine", commands=("quark", "freshquark"))
    # freshquark needs git and says nothing when the download fails.
    source("quark-engine/quark-rules", "quark-rules")
    return pip_version(folder, "quark-engine")


def apkid() -> str:
    return pip_version(venv("apkid", "apkid", "setuptools", commands=("apkid",)), "apkid")


def mobsfscan() -> str:
    # Newer semgrep releases carry no program for older systems, and pip installs them all the same.
    folder = venv("mobsfscan", "mobsfscan", "semgrep" if glibc() >= NEW_SEMGREP else "semgrep<=1.157.0")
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
    folder = source("Cyber-Buddy/APKHunt", "apkhunt")
    env = venv("apkhunt", "-r", str(folder / "requirements.txt"))
    driver = folder / "argus_driver.py"
    driver.write_text(resources.files("argus_mobile").joinpath("data/apkhunt_driver.py").read_text())
    wrapper("apkhunt", f'exec "{env}/bin/python" "{driver}" "{folder}" "$@"')
    match = re.search(r"\d+\.\d+\.\d+", (folder / "CHANGELOG.md").read_text(errors="replace"))
    return match.group(0) if match else "unknown"


def stacoan() -> str:
    need("java", hint="sudo apt install default-jre-headless")
    source("vincentcox/StaCoAn", "stacoan")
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
    folder = source("AndroBugs/AndroBugs_Framework", "androbugs")
    run(path, "pull", "-q", "python:2.7-slim")
    wrapper("androbugs", f'{CONTAINER} -v "{folder}:/androbugs:ro" -w /tmp python:2.7-slim python -B /androbugs/androbugs.py "$@"')
    return "1.0.0"


def ohmyg0sh() -> str:
    image = "mathtechstudio/ohmyg0sh:latest"
    run(docker(), "pull", "-q", image)
    wrapper("ohmyg0sh", f'{CONTAINER} {image} "$@"')
    label = '{{index .Config.Labels "org.opencontainers.image.version"}}'
    return run(docker(), "image", "inspect", "--format", label, image).strip() or "latest"


def mobsf() -> str:
    from . import mobsf_server  # it imports this module

    run(docker(), "pull", "-q", mobsf_server.IMAGE, timeout=3600)
    if not mobsf_server.renew():
        say("    Start it with: argus mobsf start")
    return mobsf_server.image_version()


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
    rules = source("bytedance/appshark", "appshark-rules")
    folder = fetch(f"{GITHUB}/bytedance/appshark/releases/download/{tag}/AppShark-{v}-all.jar", "appshark")
    wrapper("appshark", f'cd "{rules}" && exec "{home}/bin/java" -jar "{folder}/appshark.jar" "$@"')
    return v


def _npm(package: str, name: str, command: str) -> str:
    beside = node()
    npm = beside / "npm" if beside else need("npm", hint="sudo apt install nodejs npm")
    path = f'PATH="{beside}:$PATH" ' if beside else ""
    folder = opt(name)
    folder.mkdir(parents=True, exist_ok=True)
    run("env", *([f"PATH={beside}{os.pathsep}{os.environ.get('PATH', '')}"] if beside else []), npm, "install", "--silent", "--no-fund",
        "--no-audit", "--prefix", folder, f"{package}@latest")
    wrapper(command, f'{path}exec "{folder / "node_modules" / ".bin" / command}" "$@"')
    return json.loads((folder / "node_modules" / package / "package.json").read_text())["version"]


def rms() -> str:
    return _npm("rms-runtime-mobile-security", "rms", "rms")


def bagbak() -> str:
    return _npm("bagbak", "bagbak", "bagbak")


def retire() -> str:
    version = _npm("retire", "retire", "retire")
    source = "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v5.json"
    part = download(source, opt("retire") / "vulnerabilities.part")
    try:
        json.loads(part.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise InstallError("the list of known vulnerabilities did not arrive whole; try again") from exc
    part.replace(opt("retire") / "vulnerabilities.json")
    return version


@dataclass(frozen=True)
class Recipe:
    group: str
    install: Callable[[], str]
    source: str = ""  # where to look up the latest version
    command: str = ""  # file in bin/ that shows it is installed
    also: tuple[str, ...] = ()  # other packages in its environment that are updated with it


RECIPES = {
    "apktool": Recipe("core", apktool, "github:iBotPeaches/Apktool", "apktool"),
    "jadx": Recipe("core", jadx, "github:skylot/jadx", "jadx"),
    "radare2": Recipe("core", radare2, "github:radareorg/radare2", "rabin2"),
    "apkid": Recipe("core", apkid, "pypi:apkid", "apkid"),
    "quark": Recipe("core", quark, "pypi:quark-engine", "quark"),
    "mobsfscan": Recipe("core", mobsfscan, "pypi:mobsfscan", "mobsfscan"),
    "trufflehog": Recipe("core", trufflehog, "github:trufflesecurity/trufflehog", "trufflehog"),
    "ipsw": Recipe("core", ipsw, "github:blacktop/ipsw@v3.", "ipsw"),
    "rcodesign": Recipe("core", rcodesign, "github:indygreg/apple-platform-rs@apple-codesign/", "rcodesign"),
    "apkhunt": Recipe("core", apkhunt, "github:Cyber-Buddy/APKHunt", "apkhunt"),
    "stacoan": Recipe("core", stacoan, "", "stacoan"),
    "mobsf": Recipe("docker", mobsf, "github:MobSF/Mobile-Security-Framework-MobSF"),
    "ohmyg0sh": Recipe("docker", ohmyg0sh, "github:mathtechstudio/ohmyg0sh", "ohmyg0sh"),
    "androbugs": Recipe("docker", androbugs, "", "androbugs"),
    "frida": Recipe("dynamic", frida, "pypi:frida-tools", "frida", ("frida", "objection", "mitmproxy")),
    "drozer": Recipe("dynamic", drozer, "pypi:drozer", "drozer"),
    "rms": Recipe("dynamic", rms, "npm:rms-runtime-mobile-security", "rms"),
    "bagbak": Recipe("dynamic", bagbak, "npm:bagbak", "bagbak"),
    "ghidra": Recipe("advanced", ghidra, "github:NationalSecurityAgency/ghidra", "analyzeHeadless"),
    "appshark": Recipe("advanced", appshark, "github:bytedance/appshark", "appshark"),
    "retire": Recipe("advanced", retire, "npm:retire", "retire"),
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


def record(name: str, version: str) -> None:
    state = {**installed(), name: version}
    _state_file().parent.mkdir(parents=True, exist_ok=True)
    proc_file = _state_file().with_suffix(".tmp")
    proc_file.write_text(json.dumps(state, indent=1))
    proc_file.replace(_state_file())


def present(name: str, state: dict[str, str]) -> bool:
    recipe = RECIPES[name]
    folder = proc.tools_home() / "venvs" / name
    if folder.is_dir() and not (folder / "bin" / "python").exists():
        return False  # its Python was removed by a system upgrade
    return name in state and (not recipe.command or (proc.tools_home() / "bin" / recipe.command).exists())


def newer(name: str, have: str) -> bool | None:
    """Whether there is an update for a tool. None means it could not be found out."""
    recipe = RECIPES[name]
    if name in held():
        return False
    pairs = [(have, recipe.source)]
    for package in recipe.also:
        try:
            pairs.append((pip_version(proc.tools_home() / "venvs" / name, package), f"pypi:{package}"))
        except InstallError:
            pass  # a test double, or an environment that is about to be replaced
    answers = [versions.key(mine) < versions.key(found) for mine, source in pairs if (found := versions.latest(source))]
    return any(answers) if answers else None


def self_update() -> str:
    """Move Argus itself to its latest release, inside the environment the install script made."""
    here = Path(__file__).resolve()
    if sys.prefix == sys.base_prefix or not here.is_relative_to(Path(sys.prefix).resolve()):
        raise InstallError("Argus runs from a source folder. Update it there with: git pull")
    tag, latest = github("onlineanas/argus")
    if versions.key(__version__) >= versions.key(latest):
        return __version__
    extras = [e for e in metadata.metadata("argus-mobile").get_all("Provides-Extra") or [] if e != "dev" and _has_extra(e)]
    wanted = f"argus-mobile{f'[{chr(44).join(extras)}]' if extras else ''} @ {GITHUB}/onlineanas/argus/archive/refs/tags/{tag}.tar.gz"
    run(sys.executable, "-m", "pip", "install", "-q", "--upgrade", wanted)
    return latest


def _has_extra(extra: str) -> bool:
    """Whether everything an optional part of Argus needs is installed, so an update keeps that part."""
    needed = [r for r in metadata.requires("argus-mobile") or [] if re.search(rf"extra == ['\"]{re.escape(extra)}['\"]", r)]
    try:
        for requirement in needed:
            metadata.version(re.match(r"[A-Za-z0-9._-]+", requirement).group(0))
    except metadata.PackageNotFoundError:
        return False
    return bool(needed)


@contextlib.contextmanager
def patience(name: str, every: float = 60):
    """On a slow computer one tool can take ten minutes. Say that it is still going, so nobody gives up."""
    done, begun = threading.Event(), time.monotonic()

    def tell() -> None:
        while not done.wait(every):
            info(f"still installing {name}, {round((time.monotonic() - begun) / 60)} min so far; slow computers need this long")

    threading.Thread(target=tell, daemon=True).start()
    try:
        yield
    finally:
        done.set()


def install(names: list[str], update: bool = False, dry_run: bool = False, force: bool = False) -> dict[str, str]:
    """Install what is missing. Returns the tools that failed, with the reason. ``force`` starts over."""
    failed: dict[str, str] = {}
    if "argus" in names:
        names = [n for n in names if n != "argus"]
        try:
            good(f"argus {__version__ if dry_run else self_update()}")
        except InstallError as exc:
            failed["argus"] = str(exc)
            bad(f"argus: {exc}")
        if not names:
            return failed
    state = installed()
    for name in select(names):
        recipe = RECIPES[name]
        have = state.get(name) if present(name, state) else None
        if force:
            shutil.rmtree(proc.tools_home() / "venvs" / name, ignore_errors=True)
        elif have:
            outdated = newer(name, have) if update and recipe.source else False
            if not outdated:
                note = "latest version unknown, left alone" if outdated is None else "already installed"
                good(f"{name} {have} ({note})")
                continue
        if dry_run:
            info(f"would {'update' if have else 'install'} {name}")
            continue
        info(f"Installing {name} …")
        try:
            with patience(name):
                state[name] = recipe.install()
            record(name, state[name])
        # One tool's surprise must not stop the others, whatever kind of error it is.
        except Exception as exc:  # noqa: BLE001
            failed[name] = hints.with_advice(str(exc) or type(exc).__name__)
            bad(f"{name}: {failed[name]}")
            continue
        good(f"{name} {state[name]}")
    return failed
