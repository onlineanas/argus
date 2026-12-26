"""Keep credentials out of reports and saved state, and say what each one is before hiding it."""

from __future__ import annotations

import re
import secrets

from . import identify, owasp, topics
from .checks.secrets import PUBLIC, RULES
from .model import SEVERITIES, Finding, PhaseResult, RunConfig

MARK = "…[redacted]"
KEEP = 4
MASK_FROM = 8  # shorter values would also mask ordinary words elsewhere in the report
_PAIR = re.compile(r"""^\W*([A-Za-z_][\w.\- ]{0,80}?)["']?\s*[:=]\s*["']?(.+?)["';,\s]*$""", re.S)
_LITERAL = re.compile(r'"([^"]{3,300})"')


def redact(value: str) -> str:
    value = value.strip()
    return value[: min(KEEP, len(value) // 3)] + MARK


def mask(text: str, config: RunConfig) -> str:
    """Hide credentials in a whole file, by format and by what this run has found."""
    if not config.redact:
        return text
    for rule in RULES:
        if rule.id not in PUBLIC and rule.hint in text.lower().encode():
            text = re.sub(rule.pattern.pattern.decode(), lambda m: m.group(0).replace(
                m.group(m.lastindex or 0), redact(m.group(m.lastindex or 0))), text)
    known = sorted((v for v in config.options.get("_secrets", {}) if len(v) >= MASK_FROM), key=len, reverse=True)
    return re.sub("|".join(map(re.escape, known)), lambda m: redact(m.group(0)), text) if known else text


def what(finding: Finding) -> identify.Item | None:
    """Turn a tool's report of a credential into an entry that names it. None for a text shown on screen."""
    text = finding.evidence.strip()
    rule = finding.id.partition(":")[2]
    name = ""
    if finding.category:  # the extractor has said all there is to say
        return identify.Item(finding.category, text)
    if not finding.id.startswith("CHECK_SECRET_SWEEP:"):
        found = next(((r, m) for r in RULES if r.id != "generic-credential" and (m := r.pattern.search(text.encode()))), None)
        if pair := _PAIR.match(text):
            if not pair.group(2).startswith("//"):  # "https", ":" and the rest of an address
                name, text = pair.group(1).split()[-1], pair.group(2)
            if literals := _LITERAL.findall(finding.evidence):  # a line of code, or a quoted name and value
                text = literals[-1]
            if not found and (identify.is_label(name) or text.endswith(":") or re.fullmatch(r"[^\d_]*\s[^\d_]*", text)):
                return None
        if found:
            rule, text = found[0].id, found[1].group(found[1].lastindex or 0).decode("utf-8", "replace")
        elif not name and finding.id.startswith("trufflehog-"):
            item = identify.describe(text, "", finding.severity, location=finding.location)
            item.category, item.provider = "api-key", finding.title.partition(" credential")[0]
            item.service, item.why = "Credential", "TruffleHog knows this format. Confirm by hand that it is real."
            return item
        elif not name and "password" in finding.id:
            name = "password"
    return identify.describe(text, rule, finding.severity, name, location=finding.location)


def scrub(result: PhaseResult, config: RunConfig) -> PhaseResult:
    """Label a phase's findings, then redact them.

    Secrets are cut to a prefix. Anything else that repeats a credential found earlier in the run
    (a MobSF code excerpt, say) or one of the user's own API keys is masked too.
    """
    refs: dict[str, str] = config.options.setdefault("_secrets", {})

    def ref(value: str) -> str:
        return refs.setdefault(value, secrets.token_hex(6))

    own = {item["value"] for item in result.extracted}
    for finding in result.findings:
        if finding.secret and finding.evidence.strip():
            item = what(finding)
            if item is None:
                finding.severity, finding.category, finding.owasp = "info", "other", owasp.label(finding)
                continue
            finding.ref = ref(item.value)
            if item.category == "credential-url":  # hide the password where it turns up on its own as well
                ref(item.value.rpartition("@")[0].rpartition(":")[2])
            if item.value not in own:
                item.tools = [result.id]
                own.add(item.value)
                result.extracted.append(item.to_dict())
            finding.category = finding.category or item.category
        if topic := topics.find(finding):  # some tools give no reference of their own
            finding.cwe, finding.masvs = finding.cwe or topic.cwe, finding.masvs or topic.masvs
            finding.recommendation = finding.recommendation or topic.fix
        finding.owasp = finding.owasp or owasp.label(finding)
        finding.interesting = finding.interesting or SEVERITIES.index(finding.severity) <= 1
    for item in result.extracted:
        item["tools"] = item["tools"] or [result.id]
        if item["secret"]:
            item["ref"] = ref(item["value"])

    known = [v for v in refs if len(v) >= MASK_FROM] if config.redact else []
    values = sorted({v for v in (*known, *config.api_keys.values()) if v}, key=len, reverse=True)
    pattern = re.compile("|".join(map(re.escape, values))) if values else None

    def clean(text: str) -> str:
        return pattern.sub(lambda m: redact(m.group(0)), text) if pattern else text

    for finding in result.findings:
        if finding.secret and config.redact:
            finding.evidence = redact(finding.evidence)
        for name in ("title", "description", "evidence", "location"):
            setattr(finding, name, clean(getattr(finding, name)))
    for item in result.extracted:
        if item["secret"] and config.redact:
            item["value"] = redact(item["value"])
        for name in ("value", "name"):
            item[name] = clean(item[name])
    if result.reason:
        result.reason = clean(result.reason)
    result.attempts = [clean(a) for a in result.attempts]
    return result
