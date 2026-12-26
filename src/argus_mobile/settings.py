"""The per-user config file, so repeat scans do not ask the same questions."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:
    raise SystemExit("[-] argus: the Python package PyYAML is missing. Fix: run the install script again, or: "
                     f"{sys.executable} -m pip install PyYAML") from None

API_KEYS = {
    "mobsf": "ARGUS_MOBSF_API_KEY",
    "virustotal": "ARGUS_VIRUSTOTAL_API_KEY",
    "koodous": "ARGUS_KOODOUS_API_KEY",
    "pithus": "ARGUS_PITHUS_API_KEY",
    "appsweep": "ARGUS_APPSWEEP_API_KEY",
}
UPDATES = ("ask", "auto", "never")  # what to do about new releases when Argus starts
FORMATS = ("md", "html", "json", "sarif")
KNOWN = {"timeout", "phase_timeouts", "offline", "dynamic", "api_keys", "disabled", "enabled", "formats", "min_sdk",
         "mobsf_url", "options", "external_tools", "updates"}


class ConfigError(ValueError):
    pass


def config_path() -> Path:
    if path := os.environ.get("ARGUS_CONFIG"):
        return Path(path)
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "argus" / "config.yaml"


def load(path: Path | None = None) -> dict[str, Any]:
    path = path or config_path()
    if not path.exists():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"{path} cannot be read: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain settings, one per line")
    if unknown := set(data) - KNOWN:
        raise ConfigError(f"{path} has unknown settings: {', '.join(sorted(map(str, unknown)))}")
    shapes = {"api_keys": dict, "phase_timeouts": dict, "options": dict, "disabled": list, "enabled": list,
              "formats": list, "external_tools": list, "offline": bool, "dynamic": bool, "timeout": int, "min_sdk": int,
              "mobsf_url": str, "updates": str}
    for key, shape in shapes.items():
        if data.get(key) is None:
            data.pop(key, None)
        elif not isinstance(data[key], shape):
            raise ConfigError(f"{path}: {key} must be a {shape.__name__}")
    if data.get("updates", "ask") not in UPDATES:
        raise ConfigError(f"{path}: updates must be one of {', '.join(UPDATES)}")
    return data


def save(data: dict[str, Any], path: Path | None = None) -> Path:
    """Write the config readable only by the user, because it can hold API keys."""
    path = path or config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        yaml.safe_dump(data, fh, sort_keys=False)
    os.replace(tmp, path)
    return path


def api_keys(saved: dict[str, Any]) -> dict[str, str]:
    """Environment variables win over the config file."""
    keys = {k: str(v) for k, v in (saved.get("api_keys") or {}).items() if v}
    keys.update({name: os.environ[env] for name, env in API_KEYS.items() if os.environ.get(env)})
    return keys
