"""Run a private MobSF server in Docker for `argus mobsf start`."""

from __future__ import annotations

import secrets
import time

from . import installer, proc, settings
from .http import Service
from .model import ToolError
from .ui import say

IMAGE = "opensecurity/mobile-security-framework-mobsf:latest"
CONTAINER = "argus-mobsf"
START_LIMIT = 120


class ServerError(Exception):
    pass


def _docker(*args: str, env: dict[str, str] | None = None, limit: float = 60, ok: tuple[int, ...] = (0,)) -> str:
    try:
        return proc.run([installer.docker(), *args], limit, env=env, ok=ok)
    except ToolError as exc:
        raise ServerError(str(exc)) from exc


def running() -> bool:
    return bool(_docker("ps", "-q", "--filter", f"name=^{CONTAINER}$").strip())


def start(port: int = 8000, online: bool = False) -> None:
    url = f"http://127.0.0.1:{port}"
    saved = settings.load()
    if running():
        say(f"MobSF is already running at {saved.get('mobsf_url', url)}. To change it, run: argus mobsf stop")
        return
    key = secrets.token_hex(32)
    _docker("rm", "-f", CONTAINER, ok=(0, 1))
    # MobSF looks up the app in the stores and its domains on the internet. That tells outsiders which
    # app is being tested, so unless asked otherwise the container can resolve no host names.
    private = [] if online else ["--dns", "127.0.0.1", "-e", "HTTP_PROXY=", "-e", "HTTPS_PROXY=", "-e", "http_proxy=",
                                 "-e", "https_proxy=", "-e", "MOBSF_DOMAIN_MALWARE_SCAN=0"]
    # The key travels in the environment, where other users cannot read it from the process list.
    _docker("run", "-d", "--name", CONTAINER, "-p", f"127.0.0.1:{port}:8000", "-e", "MOBSF_API_KEY", *private, IMAGE,
            env={"MOBSF_API_KEY": key}, limit=1800)
    settings.save({**saved, "mobsf_url": url, "api_keys": {**(saved.get("api_keys") or {}), "mobsf": key}})
    say(f"Starting MobSF at {url} …")
    end = time.monotonic() + START_LIMIT
    while time.monotonic() < end:
        try:
            Service("MobSF", url, {"X-Mobsf-Api-Key": key}, 5).call("GET", "/api/v1/scans")
        except ToolError:
            if not running():
                raise ServerError(f"MobSF stopped while starting; see: docker logs {CONTAINER}") from None
            time.sleep(2)
            continue
        say("MobSF is ready. Its key is saved in your Argus settings and scans will use it."
            + ("" if online else " It has no internet access."))
        return
    raise ServerError(f"MobSF did not answer within {START_LIMIT}s; see: docker logs {CONTAINER}")


def stop() -> None:
    if not _docker("ps", "-aq", "--filter", f"name=^{CONTAINER}$").strip():
        say("MobSF is not running.")
        return
    _docker("rm", "-f", CONTAINER)
    say("MobSF stopped. The apps and results it held are gone.")


def status() -> bool:
    up = running()
    say(f"MobSF is {'running at ' + settings.load().get('mobsf_url', '?') if up else 'not running. Start it with: argus mobsf start'}")
    return up
