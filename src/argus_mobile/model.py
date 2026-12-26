"""Data passed between the wizard, the phase manager, the tools and the reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")


class Status(str, Enum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    SKIPPED = "SKIPPED"
    DISABLED = "DISABLED"


class Skip(str, Enum):
    """Machine-readable companion to the human reason on a phase that did not run."""

    USER = "SKIPPED_USER"
    PLATFORM = "SKIPPED_PLATFORM_MISMATCH"
    HOST = "SKIPPED_PLATFORM_UNSUPPORTED"
    TOOL_MISSING = "SKIPPED_TOOL_MISSING"
    NO_DEVICE = "SKIPPED_NO_DEVICE"
    OFFLINE = "SKIPPED_OFFLINE"
    NO_API_KEY = "SKIPPED_NO_API_KEY"
    NOT_OPTED_IN = "SKIPPED_NOT_OPTED_IN"
    NOT_APPLICABLE = "SKIPPED_NOT_APPLICABLE"
    INTERRUPTED = "SKIPPED_INTERRUPTED"


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    tool: str = ""
    description: str = ""
    evidence: str = ""
    location: str = ""
    masvs: str = ""
    cwe: str = ""
    recommendation: str = ""
    secret: bool = False  # evidence holds a credential and must be redacted
    category: str = ""  # one of identify.CATEGORIES, for findings about a value
    ref: str = ""  # links findings and extracted values that are about the same secret
    owasp: str = ""  # OWASP Mobile Top 10 (2024) label, such as "M9"
    interesting: bool = False  # shown first in reports

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {self.severity!r}")


@dataclass
class PhaseResult:
    id: str
    name: str = ""
    status: Status = Status.SUCCESS
    duration_s: float = 0.0
    reason: str | None = None
    code: str | None = None
    findings: list[Finding] = field(default_factory=list)
    artifacts: dict[str, str] = field(default_factory=dict)
    facts: dict[str, Any] = field(default_factory=dict)
    extracted: list[dict[str, Any]] = field(default_factory=list)  # identify.Item entries
    attempts: list[str] = field(default_factory=list)  # what was tried, when the usual way did not work
    version: str | None = None
    outdated: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        data["findings_count"] = len(self.findings)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PhaseResult":
        data = {k: v for k, v in data.items() if k != "findings_count"}
        data["status"] = Status(data["status"])
        data["findings"] = [Finding(**f) for f in data.get("findings", [])]
        return cls(**data)


class PhaseSkipped(Exception):
    """Raised by a tool that finds, once started, that it has nothing to do."""

    def __init__(self, reason: str, code: Skip = Skip.NOT_APPLICABLE):
        super().__init__(reason)
        self.reason, self.code = reason, code


class ToolError(Exception):
    """The tool ran and did not produce a usable result."""


class ToolTimeout(Exception):
    """The tool was killed because it used up its time."""


@dataclass
class Target:
    path: Path
    platform: str  # "android", "ios" or "file"
    app_id: str = ""
    version: str = ""
    sha256: str = ""
    md5: str = ""
    size_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        kind = {"android": "apk", "ios": "ipa"}.get(self.platform, self.platform)
        return {**asdict(self), "path": str(self.path), "type": kind}


@dataclass
class RunConfig:
    """Every choice the user made. The phase manager and tools read it; nothing else asks questions."""

    run_dir: Path = Path(".")
    authorized: bool = False
    dynamic: bool = False
    device: str | None = None  # serial or UDID, set once a device is confirmed
    offline: bool = True
    api_keys: dict[str, str] = field(default_factory=dict)
    disabled: set[str] = field(default_factory=set)
    enabled: set[str] = field(default_factory=set)  # opt-in phases the user switched on
    only: set[str] = field(default_factory=set)
    timeout: int | None = None
    phase_timeouts: dict[str, int] = field(default_factory=dict)
    formats: list[str] = field(default_factory=lambda: ["md", "html", "json", "sarif"])
    redact: bool = True
    allow_upload: bool = False
    fail_on: str = "high"
    min_sdk: int = 24
    mobsf_url: str = "http://127.0.0.1:8000"
    options: dict[str, Any] = field(default_factory=dict)
    artifacts: dict[str, str] = field(default_factory=dict)  # outputs of earlier phases

    def workdir(self, phase_id: str) -> Path:
        path = self.run_dir / "artifacts" / phase_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def timeout_for(self, phase_id: str, default: int) -> int:
        return self.phase_timeouts.get(phase_id) or self.timeout or default
