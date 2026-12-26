"""Keep credentials out of reports and saved state."""

from __future__ import annotations

from .model import PhaseResult, RunConfig

MARK = "…[redacted]"
KEEP = 4


def redact(value: str) -> str:
    value = value.strip()
    return value[: min(KEEP, len(value) // 3)] + MARK


def scrub(result: PhaseResult, config: RunConfig) -> PhaseResult:
    """Redact a phase's findings.

    Findings marked ``secret`` are cut to a prefix. Anything else that repeats a credential found
    earlier in the run (a MobSF code excerpt, say) or one of the user's own API keys is masked too.
    """
    known: list[str] = config.options.setdefault("_secrets", [])
    if config.redact:
        for finding in result.findings:
            if finding.secret:
                value = finding.evidence.strip()
                if len(value) >= 12 and value not in known:
                    known.append(value)
    values = sorted({v for v in (*(known if config.redact else ()), *config.api_keys.values()) if v},
                    key=len, reverse=True)

    def clean(text: str) -> str:
        for value in values:
            if value in text:
                text = text.replace(value, redact(value))
        return text

    for finding in result.findings:
        if finding.secret and config.redact:
            finding.evidence = redact(finding.evidence)
        for name in ("title", "description", "evidence", "location"):
            setattr(finding, name, clean(getattr(finding, name)))
    if result.reason:
        result.reason = clean(result.reason)
    return result
