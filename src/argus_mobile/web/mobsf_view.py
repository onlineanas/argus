"""MobSF's saved report, arranged for the app page. Nobody has to open or sign in to MobSF for it.

The report describes a hostile file, so any part may be missing or have an unexpected shape.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..identify import is_symbol
from ..model import Finding, RunConfig
from ..redact import mask, redact, what

LEVELS = ("high", "warning", "info", "secure", "hotspot")
ROWS = 2000
PLACES = 200
# MobSF counts code in these folders as somebody else's library and leaves it out.
NOT_READ = ("com.android.", "com.google.")
PAIR = re.compile(r'^"([^"]{1,100})"\s*:\s*"(.*)"$', re.S)
# Steps that need the internet, which the private server is not given.
OUTSIDE = re.compile(r"app details|play ?store|app ?store|domain|virustotal|update", re.I)
PROTECTIONS = {"nx": "Non-executable memory (NX)", "pie": "Position-independent code (PIE)", "arc": "Automatic reference counting (ARC)",
               "relocation_readonly": "Read-only relocations (RELRO)", "rpath": "Library search path (rpath)",
               "runpath": "Library search path (runpath)", "symbol": "Debug symbols", "encrypted": "App Store encryption"}
CREDENTIALS = re.compile(r"(://[^\s/@:]*:)[^\s/@]+@")


def rows(value: Any) -> list:
    return value if isinstance(value, list) else []


def table(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def text(value: Any) -> str:
    return "" if value is None else str(value)


def places(files: Any) -> list[dict[str, str]]:
    """Files with their line numbers. MobSF sends a mapping, a list of names or a list of records."""
    if isinstance(files, dict):
        found = [{"path": str(path), "lines": text(lines)} for path, lines in files.items()]
    else:
        found = [{"path": text(f.get("file_path") if isinstance(f, dict) else f), "lines": ""} for f in rows(files)]
    return found[:PLACES]


def row(level: Any, title: Any, detail: Any = "", files: Any = None, *refs: Any) -> dict[str, Any]:
    level = {"good": "secure", "medium": "warning"}.get(text(level).lower(), text(level).lower())
    title, detail = text(title).strip(), text(detail).strip()
    return {"level": level if level in LEVELS else "info", "title": title, "text": "" if detail == title else detail,
            "places": places(files), "refs": " · ".join(filter(None, map(text, refs)))}


def rules(value: Any, name: str = "description") -> list[dict[str, Any]]:
    """Results of MobSF's rule engine: by rule, each with metadata and files."""
    value = table(value)
    out = []
    for rule, item in table(value.get("findings", value)).items():
        if isinstance(item, dict):
            meta = table(item.get("metadata"))
            out.append(row(meta.get("severity"), meta.get(name) or rule, "", item.get("files"),
                           meta.get("cwe"), meta.get("masvs"), meta.get("owasp-mobile")))
    return out


def flags(item: Any) -> list[dict[str, Any]]:
    """The protections of one program or library: a record of records, each with a severity."""
    return [row(check.get("severity"), PROTECTIONS.get(name, name.replace("_", " ").capitalize()), check.get("description"))
            for name, check in table(item).items() if isinstance(check, dict)]


def sections(report: dict[str, Any]) -> list[dict[str, Any]]:
    certificate = [row(f[0], f[2], f[1]) for f in rows(table(report.get("certificate_analysis")).get("certificate_findings"))
                   if isinstance(f, list) and len(f) == 3]
    network = [row(f.get("severity"), f.get("description"), "Applies to: " + ", ".join(map(str, rows(f.get("scope")))))
               for f in rows(table(report.get("network_security")).get("network_findings")) if isinstance(f, dict)]
    ats = [row(f.get("severity"), f.get("issue"), f.get("description"))
           for f in rows(table(report.get("ats_analysis")).get("ats_findings")) if isinstance(f, dict)]
    manifest = [row(f.get("severity"), f.get("title"), f.get("description"))
                for f in rows(table(report.get("manifest_analysis")).get("manifest_findings")) if isinstance(f, dict)]
    binary = report.get("binary_analysis")
    if isinstance(binary, dict):  # iOS: one record for each problem of the main program
        program = [row(f.get("severity"), title, f.get("detailed_desc"), None, f.get("cwe"), f.get("masvs"), f.get("owasp-mobile"))
                   for title, f in table(binary.get("findings", binary)).items() if isinstance(f, dict)]
    else:
        program = []
    program += flags(report.get("macho_analysis"))
    libraries = [{**r, "title": f"{text(item.get('name'))}: {r['title']}"}
                 for item in [*rows(binary), *rows(report.get("dylib_analysis")), *rows(report.get("framework_analysis"))]
                 if isinstance(item, dict) for r in flags(item)]
    files = [row("info", f.get("issue") or f.get("finding"), "", f.get("files"))
             for f in rows(report.get("file_analysis")) if isinstance(f, dict)]
    firebase = [row(f.get("severity"), f.get("title"), f.get("description"))
                for f in rows(report.get("firebase_urls")) if isinstance(f, dict)]
    apkid = [row("info", kind.replace("_", " ").capitalize(), ", ".join(map(str, rows(hits))), [name])
             for name, kinds in table(report.get("apkid")).items() for kind, hits in table(kinds).items()]
    permissions = [row("info", name, "", files) for name, files in table(report.get("permission_mapping")).items()]
    found = [
        ("certificate", "Signing certificate", certificate), ("network", "Network security", network + ats),
        ("manifest", "Manifest", manifest), ("code", "Code", rules(report.get("code_analysis"))),
        ("program", "Main program", program), ("libraries", "Libraries", libraries), ("firebase", "Firebase", firebase),
        ("javascript", "JavaScript", rules(report.get("js_analysis")) if table(report.get("js_analysis")).get("findings") else []),
        ("files", "Files", files), ("behaviour", "Behaviour", rules(report.get("behaviour"))),
        ("api", "System functions used", rules(report.get("android_api") or report.get("ios_api"))),
        ("permissions", "Where permissions are used", permissions), ("apkid", "Compiler and protection", apkid),
    ]
    order = {level: i for i, level in enumerate(("high", "warning", "hotspot", "info", "secure"))}
    return [{"id": key, "title": title, "total": len(items), "rows": sorted(items, key=lambda r: order[r["level"]])[:ROWS]}
            for key, title, items in found if items]


def notes(report: dict[str, Any]) -> list[str]:
    """Why the report may say less than it seems to."""
    out = []
    package = text(report.get("package_name"))
    if package.startswith(NOT_READ) and not rules(report.get("code_analysis")):
        out.append(f"MobSF did not read this app's own code. The package name {package} makes it look like a system library. "
                   "Use the results of the other tools for the code.")
    for entry in rows(report.get("logs")):
        if isinstance(entry, dict) and entry.get("exception") and not OUTSIDE.search(text(entry.get("status"))):
            out.append(f"MobSF had a problem at the step “{text(entry.get('status'))}”: {text(entry['exception'])[-300:]}")
    return out[:20]


def hidden(report: dict[str, Any]) -> dict[str, str]:
    """The credentials in the report, to be hidden wherever they turn up."""
    found: dict[str, str] = {}
    for secret in rows(report.get("secrets")):
        item = what(Finding("mobsf-secret", "", "low", evidence=str(secret), secret=True))
        if item and item.secret and item.value.strip() and not is_symbol(str(secret)):
            found[item.value] = ""
    return found


def shorten(secret: str) -> str:
    """The start of a secret, after its name if it has one."""
    pair = PAIR.match(secret)
    return f"{pair.group(1)}: {redact(pair.group(2))}" if pair else redact(secret)


def summary(report: dict[str, Any], show_secrets: bool = False) -> dict[str, Any]:
    config = RunConfig(run_dir=Path("."), redact=not show_secrets, options={"_secrets": hidden(report)})

    def clean(value: Any) -> Any:
        if show_secrets:
            return value
        if isinstance(value, str):
            return CREDENTIALS.sub(lambda m: m.group(1) + redact("") + "@", mask(value, config)) if len(value) > 7 else value
        if isinstance(value, list):
            return [clean(v) for v in value]
        return {k: clean(v) for k, v in value.items()} if isinstance(value, dict) else value

    def flat(items: list, key: str) -> list[dict[str, str]]:
        found: dict[str, str] = {}
        for item in items:
            if isinstance(item, dict):
                for value in rows(item.get(key)):
                    found.setdefault(str(value), text(item.get("path")))
        return [{"value": v, "path": p} for v, p in sorted(found.items())][:ROWS]

    appsec, trackers = table(report.get("appsec")), table(report.get("trackers"))
    parts = sections(report)
    secrets = [str(s) for s in rows(report.get("secrets")) if not is_symbol(str(s))]
    return clean({
        "score": appsec.get("security_score"), "version": text(report.get("version")),
        "counts": {level: len(rows(appsec.get(level))) for level in LEVELS},
        "passed": [text(i.get("title")) for i in rows(appsec.get("secure")) if isinstance(i, dict)],
        "sections": parts, "notes": notes(report),
        "certificate": text(table(report.get("certificate_analysis")).get("certificate_info")
                            or table(report.get("binary_info")).get("code_signing")),
        "log": [{"time": text(e.get("timestamp")), "text": text(e.get("status"))} for e in rows(report.get("logs")) if isinstance(e, dict)],
        "libraries": [text(v) for v in rows(report.get("libraries"))][:ROWS],
        "packages": [text(v) for key in ("sbom_versioned", "sbom_packages") for v in rows(table(report.get("sbom")).get(key))][:ROWS],
        # In iOS programs MobSF also takes names from the code, such as "Data:block:", for addresses.
        "urls": [u for u in flat(rows(report.get("urls")), "urls") if "://" in u["value"]], "emails": flat(rows(report.get("emails")), "emails"),
        "trackers": [{"name": text(t.get("name")), "categories": text(t.get("categories"))}
                     for t in rows(trackers.get("trackers")) if isinstance(t, dict)],
        "tracker_database": trackers.get("total_trackers"),
        "domains": [{"name": str(name), "ip": text(table(d.get("geolocation")).get("ip")),
                     "country": text(table(d.get("geolocation")).get("country_long")), "bad": d.get("bad") == "yes"}
                    for name, d in sorted(table(report.get("domains")).items()) if isinstance(d, dict)][:ROWS],
        "permissions": {str(k): {"status": text(v.get("status")), "info": text(v.get("info")),
                                 "description": text(v.get("description") or v.get("reason"))}
                        for k, v in table(report.get("permissions")).items() if isinstance(v, dict)},
    }) | {"secrets": secrets[:ROWS] if show_secrets else [shorten(s) for s in secrets[:ROWS]]}


def link_sources(view: dict[str, Any], artifacts: Path) -> dict[str, Any]:
    """Point each place at the same file in the Files tab, where JADX has decompiled it."""
    base = artifacts / "jadx" / "out" / "sources"
    if base.is_dir():
        root = base.resolve()
        for section in view["sections"]:
            for item in section["rows"]:
                for place in item["places"]:
                    try:
                        path = (root / place["path"]).resolve()
                        if path.is_relative_to(root) and path.is_file():
                            place["file"] = f"{base.relative_to(artifacts)}/{path.relative_to(root)}"
                    except (OSError, ValueError, RuntimeError):
                        continue
    return view
