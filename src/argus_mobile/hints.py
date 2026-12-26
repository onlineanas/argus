"""Turn the errors that missing or mismatched dependencies cause into something the user can do."""

from __future__ import annotations

import re
import sys

PYTHON = f"{sys.version_info[0]}.{sys.version_info[1]}"
REPAIR = "repair it with: argus doctor --fix"

_HINTS = [(re.compile(pattern, re.I), advice) for pattern, advice in (
    (r"ensurepip is not available|No module named '?ensurepip", "run: sudo apt install python3-venv"),
    (r"externally-managed-environment", "do not use the system's pip; Argus makes its own environments: argus install"),
    (r"No space left on device|Errno 28\b", "the disk is full; free some space and try again"),
    (r"CERTIFICATE_VERIFY_FAILED|certificate verify failed|SSL certificate problem|self[- ]signed certificate in",
     "something between you and the internet replaces certificates, often a company proxy; "
     "set SSL_CERT_FILE and REQUESTS_CA_BUNDLE to its certificate file"),
    (r"requires a different Python|requires-python|No matching distribution found",
     f"no release of it supports Python {PYTHON}; install another version, such as python3.12 with python3.12-venv"),
    (r"Python\.h: No such file|Failed building wheel|Failed to build|command '[^']*(gcc|cc|g\+\+|cargo)'|Microsoft Visual",
     "there is no ready-made package for this system, so it has to be compiled: "
     "sudo apt install build-essential python3-dev libffi-dev"),
    (r"THESE PACKAGES DO NOT MATCH THE HASHES|IncompleteRead|unexpected EOF|BadZipFile", "the download was damaged; try again"),
    (r"name resolution|Could not resolve host|Network is unreachable|NewConnectionError|ProxyError|Connection refused"
     r"|Connection reset|Read timed out|ConnectTimeout|Could not find a version.*from versions: none",
     "the server cannot be reached; check your network or proxy and try again"),
    (r"UnsupportedClassVersionError|class file version", "it needs a newer Java: sudo apt install default-jre-headless"),
    (r"java: (command )?not found|JAVA_HOME is not set|Unable to locate a Java", "run: sudo apt install default-jre-headless"),
    (r"permission denied.*docker|docker\.sock.*permission denied",
     "you may not use Docker yet; run: sudo usermod -aG docker $USER, then log out and in"),
    (r"Cannot connect to the Docker daemon", "Docker is not running; start it with: sudo systemctl start docker"),
    (r"cannot load library|error while loading shared libraries|cannot open shared object file",
     "a system library is missing; run the install script for your system again"),
    (r"GLIBC(XX)?_[\d.]+' not found", "it was built for a newer Linux; update your system"),
    (r"ModuleNotFoundError|ImportError|cannot import name|bad interpreter|pkg_resources|: not found$", REPAIR),
)]


def advice(text: str) -> str:
    """What to do about an error, or an empty string if it is not a known dependency problem."""
    return next((advice for pattern, advice in _HINTS if pattern.search(text)), "")


def with_advice(message: str, output: str = "") -> str:
    found = advice(f"{message}\n{output}")
    return message if not found or found in message else f"{message}. Fix: {found}"
