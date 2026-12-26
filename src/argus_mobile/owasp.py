"""Label findings with the OWASP Mobile Top 10 (2024 edition), as a reference beside MASVS."""

from __future__ import annotations

from .model import Finding

URL = "https://owasp.org/www-project-mobile-top-10/"
TOP10 = {
    "M1": "Improper Credential Usage",
    "M2": "Inadequate Supply Chain Security",
    "M3": "Insecure Authentication/Authorization",
    "M4": "Insufficient Input/Output Validation",
    "M5": "Insecure Communication",
    "M6": "Inadequate Privacy Controls",
    "M7": "Insufficient Binary Protections",
    "M8": "Security Misconfiguration",
    "M9": "Insecure Data Storage",
    "M10": "Insufficient Cryptography",
}
_CWE = {name: label for label, names in {
    "M1": "259 321 522 798",
    "M2": "494 829 937 1035 1104 1395",
    "M3": "287 306 862 863",
    "M4": "20 22 74 78 79 89 94 502 601 749",
    "M5": "295 297 319 757",
    "M7": "215 693 919",
    "M6": "359",
    "M8": "200 276 489 530 732 926 927 1021",
    "M9": "312 313 532 538 921 922",
    "M10": "310 326 327 328 329 330 338 347 649 780",
}.items() for name in names.split()}
_MASVS = {"STORAGE": "M9", "CRYPTO": "M10", "AUTH": "M3", "NETWORK": "M5", "PLATFORM": "M8", "CODE": "M4",
          "RESILIENCE": "M7", "PRIVACY": "M6"}


def label(finding: Finding) -> str:
    """The closest category, or nothing when neither the CWE nor MASVS says enough."""
    if finding.secret:
        return "M1"
    if finding.id.startswith(("osv-", "retire-")):
        return "M2"
    cwe = finding.cwe.upper().removeprefix("CWE-").split(",")[0].strip()
    parts = finding.masvs.upper().removeprefix("MASVS-").split("-")
    return _CWE.get(cwe) or _MASVS.get(parts[0], "")


def name(label: str) -> str:
    return f"{label}: {TOP10[label]}" if label in TOP10 else ""
