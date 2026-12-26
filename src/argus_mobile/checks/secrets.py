"""Built-in check 2: hardcoded credentials, by known format and by entropy."""

from __future__ import annotations

import math
import plistlib
import re
import struct
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

from .. import axml, identify
from ..model import Finding, PhaseResult, RunConfig, Target
from ..tools.base import Tool

FILE_LIMIT = 32 * 1024 * 1024
TOTAL_LIMIT = 768 * 1024 * 1024
COUNT_LIMIT = 30_000
PER_RULE_LIMIT = 50
ENTROPY_LIMIT = 25
SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp3", ".mp4", ".ogg", ".wav", ".m4a", ".aac", ".ttf", ".otf",
    ".woff", ".woff2", ".car", ".heic", ".avif", ".rsa", ".dsa", ".ec", ".sf", ".mf", ".pak",
)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    hint: bytes  # cheap substring that must be present, lower case
    pattern: re.Pattern[bytes]


def _rule(id_: str, title: str, severity: str, hint: str, pattern: str) -> Rule:
    return Rule(id_, title, severity, hint.encode(), re.compile(pattern.encode()))


# Signature hashes and the signed provisioning profile look random but are not secrets.
SKIP_PATHS = re.compile(r"(^|/)(_CodeSignature/|embedded\.mobileprovision$|SC_Info/)")

RULES = (
    _rule("aws-access-key", "AWS access key ID", "critical", "a", r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Za-z0-9])"),
    _rule("aws-secret-key", "AWS secret access key", "critical", "aws",
          r"(?i:aws.{0,20}?secret.{0,20}?['\"=:>\s])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"),
    _rule("private-key", "Private key", "critical", "private key",
          r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    _rule("google-api-key", "Google API key", "medium", "aiza", r"(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
    _rule("google-oauth-secret", "Google OAuth client secret", "high", "gocspx-", r"GOCSPX-[A-Za-z0-9_-]{28}"),
    _rule("fcm-server-key", "Firebase Cloud Messaging server key", "critical", ":apa91",
          r"AAAA[A-Za-z0-9_-]{7}:APA91[A-Za-z0-9_-]{100,}"),
    _rule("firebase-url", "Firebase database URL", "info", "firebaseio.com", r"https://[a-z0-9.-]+\.firebaseio\.com"),
    _rule("github-token", "GitHub token", "critical", "gh", r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"),
    _rule("gitlab-token", "GitLab token", "critical", "glpat-", r"glpat-[A-Za-z0-9_-]{20,}"),
    _rule("slack-token", "Slack token", "high", "xox", r"xox[abeoprs]-[A-Za-z0-9-]{10,}"),
    _rule("slack-webhook", "Slack webhook", "high", "hooks.slack.com",
          r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    _rule("stripe-secret-key", "Stripe secret key", "critical", "k_live_", r"(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
    _rule("twilio-key", "Twilio API key", "high", "sk", r"(?<![A-Za-z0-9])SK[0-9a-f]{32}(?![A-Za-z0-9])"),
    _rule("sendgrid-key", "SendGrid API key", "critical", "sg.", r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
    _rule("mailgun-key", "Mailgun API key", "high", "key-", r"(?<![A-Za-z0-9-])key-[0-9a-f]{32}(?![0-9a-f])"),
    _rule("openai-key", "OpenAI API key", "critical", "t3blbkfj", r"sk-[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}"),
    _rule("anthropic-key", "Anthropic API key", "critical", "sk-ant-", r"sk-ant-[A-Za-z0-9_-]{32,}"),
    _rule("azure-storage-key", "Azure storage account key", "critical", "accountkey=", r"AccountKey=[A-Za-z0-9+/]{86}=="),
    _rule("telegram-token", "Telegram bot token", "high", ":aa", r"(?<![0-9A-Za-z])[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])"),
    _rule("aws-cognito-pool", "AWS Cognito identity pool", "info", "-",
          r"(?<![a-z0-9-])[a-z]{2}-[a-z]+-\d:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
    _rule("google-oauth-client", "Google OAuth client ID", "info", "apps.googleusercontent.com",
          r"[0-9]{6,}-[a-z0-9]{32}\.apps\.googleusercontent\.com"),
    _rule("google-oauth-token", "Google OAuth access token", "high", "ya29.", r"ya29\.[A-Za-z0-9_-]{30,}"),
    _rule("discord-webhook", "Discord webhook", "high", "/api/webhooks/",
          r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{30,}"),
    _rule("stripe-publishable-key", "Stripe publishable key", "info", "pk_live_", r"pk_live_[A-Za-z0-9]{20,}"),
    _rule("square-token", "Square access token", "critical", "sq0", r"sq0(?:atp|csp)-[A-Za-z0-9_-]{22,43}"),
    _rule("braintree-token", "Braintree production token", "critical", "access_token$production$",
          r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}"),
    _rule("razorpay-key", "Razorpay live key ID", "info", "rzp_live_", r"rzp_live_[A-Za-z0-9]{14,}"),
    _rule("mailchimp-key", "Mailchimp API key", "high", "-us", r"(?<![0-9a-f])[0-9a-f]{32}-us\d{1,2}(?!\w)"),
    _rule("huggingface-token", "Hugging Face token", "high", "hf_", r"(?<!\w)hf_[A-Za-z0-9]{34}(?!\w)"),
    _rule("mapbox-secret", "Mapbox secret token", "high", "sk.ey", r"(?<!\w)sk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{16,}"),
    _rule("mapbox-public", "Mapbox public token", "low", "pk.ey", r"(?<!\w)pk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{16,}"),
    _rule("npm-token", "npm access token", "critical", "npm_", r"(?<!\w)npm_[A-Za-z0-9]{36}(?!\w)"),
    _rule("shopify-token", "Shopify access token", "critical", "shp", r"(?<!\w)shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}(?!\w)"),
    _rule("digitalocean-token", "DigitalOcean token", "critical", "do", r"(?<!\w)do[por]_v1_[0-9a-f]{64}(?!\w)"),
    _rule("newrelic-key", "New Relic user key", "high", "nrak-", r"NRAK-[A-Z0-9]{27}"),
    _rule("sentry-dsn", "Sentry address", "info", "sentry", r"https://[0-9a-f]{32}@[a-z0-9.-]*sentry[a-z0-9.-]*/\d+"),
    _rule("jwt", "JSON Web Token", "medium", "eyj", r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}"),
    _rule("basic-auth-url", "Credentials inside a URL", "high", "://",
          r"\b(?:https?|ftp|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s/:@'\"<>\x00-\x1f{}$%]{1,64}:[^\s/:@'\"<>\x00-\x1f{}$]{3,64}@[A-Za-z0-9.-]+"),
    _rule("generic-credential", "Value assigned to a credential name", "medium", "",
          r"(?i)(?:api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|auth[_-]?token|secret[_-]?key|passw(?:or)?d)"
          r"[\"']?(?:\s*[:=]\s*|\s*,\s*|>)[\"']?([A-Za-z0-9_\-/+=.!@#$^&*]{8,120})[\"'<\s;]"),
)
# Meant to be in the app, so there is nothing to hide in the report.
PUBLIC = {"firebase-url", "sentry-dsn", "google-oauth-client", "aws-cognito-pool"}
_CREDENTIAL_HINTS = (b"key", b"secret", b"token", b"passw")
_TOKEN = re.compile(rb"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{32,120}={0,2}(?![A-Za-z0-9+/=_-])")
_PLACEHOLDER = re.compile(rb"(?i)example|changeme|placeholder|your[_-]|xxxx|\*\*\*|0123456789|abcdefgh|<|\$\{|@string")
_ALPHABET = re.compile(rb"ABCDEFGH|abcdefgh|01234567")


def entropy(value: bytes) -> float:
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in Counter(value).values()) if total else 0.0


def dex_strings(data: bytes) -> bytes:
    """The string table of a DEX file, one per line.

    Read through the table: each string is preceded by its length, and for strings of 48 to 122
    characters that byte is itself a letter or digit that would spoil a match on raw bytes.
    """
    try:
        count, offset = struct.unpack_from("<II", data, 0x38)
        out = []
        for (pos,) in struct.iter_unpack("<I", data[offset : offset + 4 * min(count, len(data) // 4)]):
            while data[pos] & 0x80:
                pos += 1
            end = data.index(b"\0", pos + 1)
            out.append(data[pos + 1 : end])
        return b"\n".join(out)
    except (struct.error, IndexError, ValueError):
        return data


def _plist_lines(value, key="") -> Iterator[str]:
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _plist_lines(v, str(k))
    elif isinstance(value, list):
        for v in value:
            yield from _plist_lines(v, key)
    elif isinstance(value, bytes):
        yield f'{key} = "{value[:4096].decode("latin-1")}"'
    else:
        yield f'{key} = "{value}"'


def readable(name: str, data: bytes) -> tuple[bytes, bool]:
    """Turn a file into bytes worth matching, and say whether line numbers in it mean anything."""
    if data[:4] == b"dex\n":
        return dex_strings(data), False
    if axml.is_axml(data):
        try:
            return "\n".join(axml.string_pool(data, 8)).encode("utf-8", "replace"), False
        except (axml.AxmlError, struct.error):
            return data, False
    if data[:4] == b"\x02\x00\x0c\x00":  # resources.arsc: a global string pool follows the header
        try:
            return "\n".join(axml.string_pool(data, 12)).encode("utf-8", "replace"), False
        except (axml.AxmlError, struct.error):
            return data, False
    if data[:6] == b"bplist":
        try:
            return "\n".join(_plist_lines(plistlib.loads(data))).encode("utf-8", "replace"), False
        except Exception:
            return data, False
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace").encode(), True
    return data, b"\0" not in data[:4096]


def scan_bytes(name: str, data: bytes) -> list[tuple[str, str, str, str, str]]:
    """Return (rule id, title, severity, value, location) for each distinct candidate."""
    text, has_lines = readable(name, data)
    lower = text.lower()
    hits: dict[bytes, tuple[str, str, str, str, str]] = {}

    def add(rule_id: str, title: str, severity: str, value: bytes, at: int) -> None:
        if value not in hits:
            where = f"{name}:{text.count(bytes([10]), 0, at) + 1}" if has_lines else name
            hits[value] = (rule_id, title, severity, value.decode("utf-8", "replace"), where)

    for rule in RULES:
        if rule.id == "generic-credential":
            if not any(h in lower for h in _CREDENTIAL_HINTS):
                continue
        elif rule.hint not in lower:
            continue
        for n, match in enumerate(rule.pattern.finditer(text)):
            if n >= PER_RULE_LIMIT:
                break
            value = match.group(match.lastindex or 0)
            if any(value in seen or seen in value for seen in hits):
                continue
            if rule.id == "generic-credential" and (_PLACEHOLDER.search(value) or entropy(value) < 3.0
                                                    or not re.search(rb"\d", value)):
                continue
            add(rule.id, rule.title, rule.severity, value, match.start())

    found = 0
    for match in _TOKEN.finditer(text):
        value = match.group(0)
        if found >= ENTROPY_LIMIT:
            break
        if (value.count(b"/") > 2 or value.count(b"_") > 3 or value.count(b"-") > 3 or _ALPHABET.search(value)
                or not (re.search(rb"[A-Z]", value) and re.search(rb"[a-z]", value))
                or len(re.findall(rb"\d", value)) < 3 or entropy(value) < 4.3
                or any(value in seen or seen in value for seen in hits)):
            continue
        if identify.is_symbol(value.decode("ascii", "replace")):
            continue
        add("high-entropy", "High-entropy string", "low", value, match.start())
        found += 1
    return list(hits.values())


def iter_files(target: Target, notes: list[str]) -> Iterator[tuple[str, bytes]]:
    if target.platform == "file":
        with Path(target.path).open("rb") as fh:
            yield target.path.name, fh.read(FILE_LIMIT)
        if target.size_bytes > FILE_LIMIT:
            notes.append(f"only the first {FILE_LIMIT >> 20} MB were read")
        return
    total = cut = 0
    with zipfile.ZipFile(target.path) as zf:
        members = [m for m in zf.infolist() if not m.is_dir()
                   and not m.filename.lower().endswith(SKIP_SUFFIXES) and not SKIP_PATHS.search(m.filename)]
        # Code and configuration first, so a cap only ever costs us large assets.
        members.sort(key=lambda m: (not re.search(r"\.(dex|xml|plist|json|js|properties|arsc)$", m.filename), m.file_size))
        for index, info in enumerate(members):
            if index >= COUNT_LIMIT or total >= TOTAL_LIMIT:
                notes.append(f"stopped at the size cap; {len(members) - index} files were not read")
                break
            try:
                with zf.open(info) as fh:
                    data = fh.read(FILE_LIMIT)
                    cut += bool(fh.read(1))
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError, ValueError) as exc:
                notes.append(f"{info.filename} could not be read: {exc}")
                continue
            total += len(data)
            yield info.filename, data
    if cut:
        notes.append(f"{cut} files larger than {FILE_LIMIT >> 20} MB were read only in part")


class Secrets(Tool):
    id = "secrets"
    name = "Secret scanner"
    platforms = ("android", "ios", "file")
    tier = "builtin"
    license = "MIT"
    summary = "Keys, tokens, private keys, credentials in URLs and high-entropy strings in every file"
    timeout = 300

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        notes: list[str] = []
        seen: dict[str, Finding] = {}
        entropic = 0
        for name, data in iter_files(target, notes):
            for rule_id, title, severity, value, where in scan_bytes(name, data):
                if value in seen:
                    if where not in seen[value].location and seen[value].location.count(",") < 4:
                        seen[value].location += f", {where}"
                    continue
                if rule_id == "high-entropy":
                    entropic += 1
                    if entropic > ENTROPY_LIMIT:
                        continue
                seen[value] = Finding(
                    f"CHECK_SECRET_SWEEP:{rule_id}", f"{title} (candidate)", severity, evidence=value, location=where,
                    masvs="MASVS-STORAGE-1", cwe="CWE-798", secret=rule_id not in PUBLIC,
                    recommendation="Confirm by hand. If it is real, revoke it and keep it on a server.",
                )
        if entropic > ENTROPY_LIMIT:
            notes.append(f"{entropic - ENTROPY_LIMIT} more high-entropy strings were left out")
        findings = list(seen.values())
        if notes:
            findings.append(Finding("CHECK_SECRET_SWEEP:coverage", "Parts of the file were not scanned", "info",
                                    evidence="; ".join(notes[:10])))
        return self.result(findings=findings)
