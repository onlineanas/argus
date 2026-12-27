"""Start the web version: ``argus-web`` or ``argus web``.

Nothing outside the standard library is imported at the top, so missing packages can be reported, or fetched, here.
"""

from __future__ import annotations

import argparse
import fcntl
import importlib
import importlib.metadata
import importlib.util
import logging
import os
import re
import signal
import ssl
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path
from typing import Any

from .. import __version__, proc, settings
from ..ui import ask_secret, paint, say
from . import service

PORT = 8765
NEEDS = ("flask", "cheroot", "cryptography")
LOOPBACK = ("127.0.0.1", "localhost", "::1")


class StartError(Exception):
    pass


def options(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
    p.formatter_class = argparse.RawDescriptionHelpFormatter
    p.add_argument("action", nargs="?", choices=list(service.ACTIONS), metavar="ACTION", help="see below; without one it runs in this terminal")
    p.epilog = "actions:\n" + "\n".join(f"  {name:<10} {text}" for name, text in service.ACTIONS.items())
    p.add_argument("--host", default="127.0.0.1", metavar="ADDRESS",
                   help="address to listen on; 0.0.0.0 lets other computers connect (default: this computer only)")
    p.add_argument("--port", type=int, default=PORT, help=f"default {PORT}")
    p.add_argument("--allow-host", action="append", default=[], metavar="NAME",
                   help="also answer to this name, for example argus.lan; IP addresses always work")
    p.add_argument("--cert", type=Path, metavar="FILE", help="your own certificate (PEM) instead of the self-signed one")
    p.add_argument("--key", type=Path, metavar="FILE", help="the private key for --cert")
    p.add_argument("--new-cert", action="store_true", help="make a new self-signed certificate")
    p.add_argument("--http", action="store_true", help="no encryption; only for use behind your own HTTPS proxy")
    p.add_argument("--max-upload", type=int, default=1024, metavar="MB", help="largest file to accept (default 1024)")
    p.add_argument("--jobs", type=int, default=1, metavar="N", help="scans to run at the same time (default 1)")
    p.add_argument("--no-update-check", action="store_true", help="never look for new tool versions")
    p.add_argument("--no-browser", action="store_true", help="do not open a browser")
    p.add_argument("--set-password", action="store_true", help="choose a new password and exit")
    return p


def home() -> Path:
    return Path(os.environ.get("ARGUS_WEB_HOME") or proc.tools_home() / "web")


# -- packages -----------------------------------------------------------------------------------------


def broken() -> dict[str, str]:
    """The packages that cannot be imported, with the reason."""
    out = {}
    for name in NEEDS:
        try:
            importlib.import_module(name)
        except Exception as exc:  # a half-installed or mismatched package can raise anything
            out[name] = f"{type(exc).__name__}: {exc}"
    return out


def requirements() -> list[str]:
    """What the ``web`` extra asks for, or the bare names if the metadata is missing."""
    try:
        listed = importlib.metadata.requires("argus-mobile") or []
    except importlib.metadata.PackageNotFoundError:
        listed = []
    wanted = [r.partition(";")[0].strip() for r in listed if re.search(r"extra\s*==\s*['\"]web['\"]", r)]
    return wanted or list(NEEDS)


def ensure_packages() -> None:
    """Install what is missing, but only into Argus's own environment, never into the system's Python."""
    missing = broken()
    if not missing:
        return
    wanted = requirements()
    say(paint(f"[!] The web version needs packages that are not usable yet: {', '.join(missing)}", "yellow"))
    by_hand = f"{sys.executable} -m pip install --upgrade {' '.join(repr(w) for w in wanted)}"
    if sys.prefix == sys.base_prefix:
        raise StartError("this Python belongs to the system, so Argus will not change it. Run the installer again with --web, "
                         f"or use a virtual environment and run:\n    {by_hand}")
    say("[*] Installing them now ...")
    if subprocess.run([sys.executable, "-m", "pip", "--version"], capture_output=True, check=False).returncode:
        subprocess.run([sys.executable, "-m", "ensurepip", "--upgrade"], capture_output=True, check=False)
    # Reinstalling only helps with packages that are there but do not load.
    present = [name for name in missing if importlib.util.find_spec(name)]
    done = subprocess.run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--upgrade",
                           *(["--force-reinstall"] if present else []), *wanted],
                          capture_output=True, text=True, errors="replace", check=False)
    if done.returncode:
        lines = [ln for ln in (done.stderr + done.stdout).splitlines() if ln.strip()]
        reason = next((ln for ln in lines if ln.lower().startswith("error")), (lines or ["no output"])[-1])
        raise StartError(f"pip could not install them: {reason.strip()[:300]}\n    Check the internet connection, then run:\n    {by_hand}")
    # A fresh process sees the new packages for certain.
    if os.environ.get("ARGUS_WEB_RETRY"):
        raise StartError(f"they are installed but still do not load ({'; '.join(missing.values())}).\n"
                         f"    Delete {sys.prefix} and run the Argus installer again.")
    os.environ["ARGUS_WEB_RETRY"] = "1"
    os.execv(sys.executable, [sys.executable, "-m", "argus_mobile.web.launch", *sys.argv[1:]])


def given(args: argparse.Namespace) -> list[str]:
    """The options that differ from the defaults, to pass on to the server in the background."""
    out = []
    for action in options(argparse.ArgumentParser())._actions:
        value = getattr(args, action.dest, None)
        if not action.option_strings or action.dest in ("help", "set_password", "no_browser") or value in (None, action.default):
            continue
        for item in value if isinstance(value, list) else [value]:
            out += [action.option_strings[0]] if item is True else [action.option_strings[0], str(item.resolve() if isinstance(item, Path) else item)]
    return out


# -- starting -----------------------------------------------------------------------------------------


def open_home(folder: Path) -> Any:
    """Create the data folder and claim it, so two servers cannot work on the same scans."""
    try:
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock = (folder / "lock").open("w")
    except OSError as exc:
        raise StartError(f"cannot write to {folder}: {exc.strerror}. Fix its permissions, or set ARGUS_WEB_HOME to another folder.") from exc
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        raise StartError("Argus web is already running. See its address with: argus-web status     Stop it with: argus-web stop") from exc
    return lock


def certificate(args: argparse.Namespace, folder: Path) -> tuple[Path, Path] | None:
    from . import tls

    if args.http:
        return None
    if bool(args.cert) != bool(args.key):
        raise StartError("--cert and --key belong together")
    if args.cert:
        pair = args.cert, args.key
    else:
        pair = tls.ensure(folder, [*tls.addresses(args.host), *args.allow_host], args.new_cert)
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(*pair)
    except (OSError, ssl.SSLError) as exc:
        raise StartError(f"the certificate cannot be used: {exc}") from exc
    return pair


def change_password(folder: Path) -> None:
    from .auth import Account

    account = Account(folder / "account.yaml")
    first = ask_secret("New password")
    if first != ask_secret("The same password again"):
        raise StartError("the two passwords are not the same; nothing was changed")
    try:
        account.set_password(first)
    except ValueError as exc:
        raise StartError(f"nothing was changed: {exc}") from exc
    say(paint("[+] Password changed. Everyone is signed out.", "green"))


def serve(args: argparse.Namespace) -> int:
    ensure_packages()
    if not 1 <= args.port <= 65535 or args.max_upload < 1 or args.jobs < 1:
        raise StartError("--port, --max-upload and --jobs must be positive, and the port at most 65535")
    folder = home()
    lock = open_home(folder)
    if args.set_password:
        change_password(folder)
        return 0
    settings.load()  # say now, not in the browser, if the settings file is damaged

    from cheroot import wsgi
    from cheroot.ssl.builtin import BuiltinSSLAdapter

    from . import tls
    from .server import App, create

    pair = certificate(args, folder)
    core = App(folder, args.max_upload << 20, args.jobs, not args.no_update_check, tuple(args.allow_host), secure=pair is not None)
    server = wsgi.Server((args.host, args.port), create(core), numthreads=16, server_name="argus", timeout=60)
    server.error_log = quiet
    if pair:
        server.ssl_adapter = BuiltinSSLAdapter(*map(str, pair))
    try:
        server.prepare()
    except OSError as exc:
        core.close()
        raise StartError(f"cannot listen on {args.host}:{args.port}: {exc.strerror or exc}. "
                         "Another program may be using the port; choose another with --port.") from exc
    sys.unraisablehook = unraisable
    if token := os.environ.pop("ARGUS_WEB_TOKEN", None):  # from argus-web start, which has shown the link
        core.account.login_token = token
    service.note(folder, addresses(args, pair is not None))
    announce(args, core, tls.fingerprint(pair[0]) if pair and not args.cert else None, pair is not None)
    core.components.watch()

    def stop(*_: object) -> None:
        threading.Thread(target=server.stop, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stop)
    try:
        server.serve()
    finally:
        say("\n[*] Stopping. Running scans are kept and can be resumed.")
        core.close()
        server.stop()
        service.forget(folder)
        lock.close()
    return 0


def quiet(msg: str = "", level: int = 20, traceback: bool = False) -> None:
    """Browsers hang up on a self-signed certificate until it is accepted. That is not worth a traceback."""
    if level >= logging.ERROR and "ssl" not in msg.lower():
        logging.getLogger("argus.web").error(msg, exc_info=traceback)


def unraisable(event: Any) -> None:
    """The same hang-ups, noticed again when Python tidies the closed connection away."""
    if not isinstance(event.exc_value, OSError):
        sys.__unraisablehook__(event)


def addresses(args: argparse.Namespace, secure: bool) -> list[str]:
    from . import tls

    local = "localhost" if args.host in (*LOOPBACK, "0.0.0.0", "::") else args.host
    names = [local] if args.host in LOOPBACK else list(dict.fromkeys([local, *(a for a in tls.addresses(args.host) if a not in LOOPBACK)]))
    return [f"{'https' if secure else 'http'}://{f'[{name}]' if ':' in name else name}:{args.port}" for name in names]


def announce(args: argparse.Namespace, core: Any, fingerprint: str | None, secure: bool) -> None:
    urls = addresses(args, secure)
    say(paint(f"\nArgus web {__version__}", "bold"))
    for url in urls:
        say(f"    {url}")
    if core.account.first_password:
        say(f"\n[+] First start. Your password is  {paint(core.account.first_password, 'bold')}")
        say("    Note it now; it is not shown again. Change it under Settings, or with: argus-web password")
    if fingerprint:
        say("\n[*] The certificate was made on this computer, so the browser warns once. Accept it if the SHA-256 fingerprint is\n"
            f"    {fingerprint}")
    if not secure and args.host not in LOOPBACK:
        say(paint("\n[!] --http sends your password and the apps unencrypted. Only use it behind an HTTPS proxy.", "yellow"))
    if args.host not in LOOPBACK:
        say(paint("[!] Other computers can reach this server. Keep it off the public internet.", "yellow"))
    if os.geteuid() == 0:
        say(paint("[!] Running as root is not needed, and riskier: the tools open files you may not trust.", "yellow"))
    if sys.stdout.isatty():  # never in a log file
        link = f"{urls[0]}/signin/{core.account.new_token()}"
        say(f"\n[*] Sign in without the password, once:\n    {link}")
        if not args.no_browser and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) and os.geteuid() != 0:
            threading.Timer(1, webbrowser.open, [link]).start()
    say("\nPress Ctrl+C to stop.\n")


def run(args: argparse.Namespace) -> int:
    proc.activate_tools_path()
    try:
        if args.action:
            ensure_packages()
            return service.handle(args, home(), given(args), change_password)
        return serve(args)
    except (StartError, service.ServiceError, settings.ConfigError) as exc:
        print(f"[-] argus-web: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        return 130


def main(argv: list[str] | None = None) -> int:
    p = options(argparse.ArgumentParser(prog="argus-web", description="Argus in the browser, on your own computer or server."))
    p.add_argument("--version", action="version", version=f"argus {__version__}")
    return run(p.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main([a for a in sys.argv[1:] if a != "web"]))
