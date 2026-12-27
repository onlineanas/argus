"""Run the web version in the background: ``argus-web start``, ``stop``, ``status``, and ``enable`` to start it with the computer."""

from __future__ import annotations

import argparse
import fcntl
import getpass
import json
import os
import secrets
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .. import proc
from ..ui import paint, say

ACTIONS = {
    "start": "start in the background; you can close the terminal",
    "stop": "stop it",
    "restart": "stop it and start it again",
    "status": "say whether it runs, and at which address",
    "enable": "start it whenever this computer starts (asks for sudo)",
    "disable": "no longer start it with the computer",
    "password": "choose a new password, also when the old one is lost",
    "logs": "show the last lines of its output",
}
NAME = "argus-web.service"
UNIT = Path("/etc/systemd/system") / NAME
WAIT = 90  # small virtual machines need a while


class ServiceError(Exception):
    pass


# -- who is running -----------------------------------------------------------------------------------


def running(folder: Path) -> dict | None:
    """What the running server wrote about itself. The lock tells whether it is still there, even after a crash or restart."""
    try:
        with (folder / "lock").open("r") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return None
            except OSError:
                pass
    except OSError:
        return None
    try:
        return json.loads((folder / "running.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def note(folder: Path, urls: list[str]) -> None:
    """Called by the server once it accepts connections."""
    part = folder / "running.json.tmp"
    part.write_text(json.dumps({"pid": os.getpid(), "urls": urls}), encoding="utf-8")
    part.replace(folder / "running.json")


def forget(folder: Path) -> None:
    (folder / "running.json").unlink(missing_ok=True)


# -- systemd ------------------------------------------------------------------------------------------


def has_systemd() -> bool:
    return Path("/run/systemd/system").is_dir() and bool(shutil.which("systemctl"))


def ours() -> bool:
    """Whether the installed service is this user's."""
    try:
        return f"\nUser={getpass.getuser()}\n" in UNIT.read_text(encoding="utf-8")
    except OSError:
        return False


def as_root(*argv: str) -> None:
    if os.geteuid():
        if not shutil.which("sudo"):
            raise ServiceError(f"this needs root. Run as root: {shlex.join(argv)}")
        argv = ("sudo", *argv)
    if subprocess.run(argv, check=False).returncode:
        raise ServiceError(f"this did not work: {shlex.join(argv)}")


def quoted(text: str) -> str:
    """For a unit file, where % and $ have a meaning."""
    text = text.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{text}"'


def unit(options: list[str]) -> str:
    command = [sys.executable, "-m", "argus_mobile.web.launch", "--no-browser", *options]
    keep = {name: os.environ[name] for name in ("ARGUS_HOME", "ARGUS_WEB_HOME", "ARGUS_CONFIG", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
                                                "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE") if os.environ.get(name)}
    keep |= {"HOME": str(Path.home()), "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
    settings = "\n".join(f"Environment={quoted(f'{k}={v}').replace('$$', '$')}" for k, v in sorted(keep.items()))
    return f"""# Made by: argus-web enable. Removed by: argus-web disable
[Unit]
Description=Argus web, mobile app security testing
Wants=network-online.target
After=network-online.target

[Service]
User={getpass.getuser()}
{settings}
WorkingDirectory={str(Path.home()).replace('%', '%%')}
ExecStart={' '.join(map(quoted, command))}
Restart=on-failure
RestartSec=5
TimeoutStopSec=60

[Install]
WantedBy=multi-user.target
"""


# -- actions ------------------------------------------------------------------------------------------


def wait_until_up(folder: Path, child: subprocess.Popen | None, log: Path) -> dict:
    end = time.monotonic() + WAIT
    while time.monotonic() < end:
        if (state := running(folder)) and state.get("urls"):
            return state
        if child and child.poll() is not None:
            break
        time.sleep(0.2)
    lines = log.read_text(encoding="utf-8", errors="replace").strip().splitlines()[-8:] if log.exists() else []
    raise ServiceError("it did not start. " + ("Its last words were:\n    " + "\n    ".join(lines) if lines else "See: argus-web logs"))


def first_password(folder: Path) -> str | None:
    """Make the account here, so that the password is shown in the terminal and never lands in a log."""
    from .auth import Account

    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    return Account(folder / "account.yaml").first_password


def show(state: dict, password: str | None = None, link: str | None = None, note_password: bool = True) -> None:
    urls = state.get("urls") or []
    say(paint("\n[+] The web version is running. Open this in your browser:", "green"))
    for url in urls:
        say(f"\n        {paint(url, 'bold')}")
    if link:
        say(f"\n    or this link, which signs you in once without the password:\n\n        {link}")
    if password:
        say(f"\n    Password:  {paint(password, 'bold')}")
        say("    Note it now; it is not shown again.")
    elif note_password:
        say("\n    Sign in with your password. Lost it? argus-web password")
    say("\n    The browser warns about the certificate, because Argus made it itself on this computer. That is expected:")
    say("    choose Advanced, then Accept the risk (Firefox) or Proceed (Chrome).")
    if all("localhost" in u or "127.0.0.1" in u for u in urls):
        say("\n    Only this computer can open it. To let others in, such as the host of a virtual machine:")
        say("        argus-web stop && argus-web start --host 0.0.0.0")
    say("\n    Stop it with: argus-web stop")


def start(folder: Path, options: list[str]) -> None:
    if (state := running(folder)) is not None:
        show(state)
        return
    password = first_password(folder)
    log = folder / "web.log"
    if ours() and has_systemd():
        if options:
            raise ServiceError(f"it is set to start with the computer. To change its options: argus-web enable {shlex.join(options)}")
        as_root("systemctl", "start", NAME)
        show(wait_until_up(folder, None, log), password)
        return
    token = secrets.token_urlsafe(24)
    with os.fdopen(os.open(log, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as out:
        child = subprocess.Popen([sys.executable, "-m", "argus_mobile.web.launch", "--no-browser", *options], stdin=subprocess.DEVNULL, stdout=out,
                                 stderr=subprocess.STDOUT, start_new_session=True, cwd=Path.home(),
                                 env={**os.environ, "ARGUS_WEB_TOKEN": token, "PYTHONUNBUFFERED": "1"})
    try:
        state = wait_until_up(folder, child, log)
    except ServiceError:
        if password:  # nobody has seen it, so the next start shows a new one
            (folder / "account.yaml").unlink(missing_ok=True)
        raise
    show(state, password, f"{state['urls'][0]}/signin/{token}")


def stop(folder: Path) -> None:
    state = running(folder)
    if state is None:
        say("[*] The web version is not running.")
        return
    if ours() and has_systemd() and subprocess.run(["systemctl", "is-active", "-q", NAME], check=False).returncode == 0:
        as_root("systemctl", "stop", NAME)
    elif pid := state.get("pid"):
        os.kill(pid, signal.SIGTERM)
    end = time.monotonic() + 60
    while running(folder) is not None:
        if time.monotonic() > end:
            raise ServiceError("it is still busy stopping; look again with: argus-web status")
        time.sleep(0.2)
    say(paint("[+] Stopped. Running scans are kept and can be resumed.", "green"))


def status(folder: Path) -> int:
    state = running(folder)
    if state is None:
        say("[*] The web version is not running. Start it with: argus-web start")
    else:
        show(state)
    say(f"    Starts with the computer: {'yes' if ours() else 'no; turn it on with: argus-web enable'}")
    return 0 if state is not None else 3


def enable(folder: Path, options: list[str]) -> None:
    if not has_systemd():
        raise ServiceError("this system does not use systemd (a container, or an older WSL), so Argus cannot start with it. "
                           "After a restart, type: argus-web start")
    password = first_password(folder)
    if running(folder) is not None:
        stop(folder)
    if os.geteuid():
        say("[*] Adding the service needs sudo, which may ask for your password.")
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / NAME
        file.write_text(unit(options), encoding="utf-8")
        as_root("install", "-m", "644", str(file), str(UNIT))
    as_root("systemctl", "daemon-reload")
    as_root("systemctl", "enable", "-q", NAME)
    as_root("systemctl", "restart", NAME)
    show(wait_until_up(folder, None, folder / "none"), password)
    say("    It now also starts whenever this computer starts. Turn that off with: argus-web disable")


def disable() -> None:
    if not ours():
        say("[*] It does not start with the computer.")
        return
    as_root("systemctl", "disable", "-q", "--now", NAME)
    as_root("rm", "-f", str(UNIT))
    as_root("systemctl", "daemon-reload")
    say(paint("[+] It no longer starts with the computer, and it is stopped now. Start it by hand with: argus-web start", "green"))


def logs(folder: Path) -> None:
    if ours() and has_systemd():
        subprocess.run([*(["sudo"] if os.geteuid() else []), "journalctl", "-u", NAME, "-n", "50", "--no-pager"], check=False)
    elif (folder / "web.log").exists():
        say((folder / "web.log").read_text(encoding="utf-8", errors="replace").rstrip())
    else:
        say("[*] There is no output yet.")


def handle(args: argparse.Namespace, folder: Path, options: list[str], change_password) -> int:
    """One of ACTIONS. ``options`` are the command line's other words, for the server itself."""
    proc.activate_tools_path()
    if args.action in ("start", "restart", "enable") and os.geteuid() == 0:
        say(paint("[!] Running as root is not needed, and riskier: the tools open files you may not trust.", "yellow"))
    if args.action == "start":
        start(folder, options)
    elif args.action == "stop":
        stop(folder)
    elif args.action == "restart":
        if running(folder) is not None:
            stop(folder)
        start(folder, options)
    elif args.action == "status":
        return status(folder)
    elif args.action == "enable":
        enable(folder, options)
    elif args.action == "disable":
        disable()
    elif args.action == "logs":
        logs(folder)
    elif args.action == "password":
        again = running(folder) is not None
        if again and not ours():
            stop(folder)
        change_password(folder)
        if again and ours():
            as_root("systemctl", "restart", NAME)
        elif again:
            say("[*] Start it again with: argus-web start")
    return 0
