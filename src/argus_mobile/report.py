"""Write one report, in Markdown, HTML, JSON and SARIF, from the finished phases."""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__, appfiles, identify, owasp, report_html, topics
from .checks import protections
from .identify import Item
from .manager import write_atomic
from .model import SEVERITIES, Finding, PhaseResult, RunConfig, Target
from .redact import mask
from .tools.common import locations

NOTICE = ("Authorized testing only. Findings are leads for a person to confirm, not proof of a vulnerability. "
          "Secret matches in particular are candidates.")
PREVIEW = {"manifest": "AndroidManifest.xml", "network_config": "Network security configuration", "info_plist": "Info.plist",
           "entitlements": "Entitlements"}
PREVIEW_LIMIT = 200_000
TABLE_ROWS = 50


def combine(findings: list[Finding], items: list[Item]) -> list[dict[str, Any]]:
    """One entry per problem: the same secret, or the same known issue, as told by every tool that saw it."""
    named = {i.ref: i for i in items if i.ref}
    groups: dict[tuple[str, str], list[Finding]] = {}
    for number, finding in enumerate(findings):
        topic = topics.find(finding)
        key = ("random", "") if finding.category == "other" else ("behaviour", "") if finding.id.startswith("quark-") else ("secret", finding.ref) if finding.ref else ("topic", topic.id) if topic else ("", str(number))
        groups.setdefault(key, []).append(finding)
    out = []
    for (kind, key), group in groups.items():
        # Argus's own checks look at the setting itself, so their word on severity goes before a tool's guess.
        first = min(group, key=lambda f: (not f.id.startswith("CHECK_"), SEVERITIES.index(f.severity)))
        entry = dict(vars(first))
        entry["tools"] = list(dict.fromkeys(f.tool for f in group))
        entry["interesting"] = any(f.interesting for f in group) and first.severity != "info"
        places = [p for f in group for p in (f.location.split(", ") if f.location else [])]
        if len(group) > 1:
            entry["location"] = locations(places, 10)
            entry["description"] = first.description or next((f.description for f in group if f.description), "")
            entry["evidence"] = "; ".join(dict.fromkeys(f.evidence for f in group if f.evidence and f.id == first.id)) or next(
                (f.evidence for f in group if f.evidence), "")
            entry["sources"] = [{k: getattr(f, k) for k in ("tool", "id", "title", "severity", "evidence", "location", "description")}
                                for f in group]
        if kind == "behaviour" and len(group) > 1:
            entry.update(title=f"Behaviours seen in the code ({len(group)})", id="quark", severity="info", location="",
                         evidence="; ".join(dict.fromkeys(f.title for f in group)), sources=[])
        elif kind == "random":
            values = len({f.ref or f.evidence for f in group})
            entry.update(title=f"Random looking strings ({values})", severity="info", interesting=False, owasp="",
                         evidence=locations((f.evidence for f in group), 12), description="Text with no known format. Some of it may be keys. "
                         "The extracted data lists every value.", impact="", category="other")
        elif kind == "topic":
            topic = next(t for t in topics.TOPICS if t.id == key)
            entry.update(title=topic.title, description=entry["description"] or topic.impact, impact=topic.impact)
        elif item := named.get(key):
            label = item.service if item.service not in ("", "Unknown") else identify.CATEGORIES.get(item.category, "")
            if item.category != "other":
                entry.update(
                    title=f"{item.provider + ': ' if item.provider else 'Hardcoded '}{label if item.provider else label[:1].lower() + label[1:]}"
                          f"{f' ({item.name})' if item.name else ''}",
                    severity=item.severity, impact=item.why, confidence=item.confidence,
                    interesting=item.interesting, description="", location=locations(item.locations, 10))
            entry["category"] = item.category
        out.append(entry)
    out.sort(key=lambda f: (SEVERITIES.index(f["severity"]), not f["interesting"], f["title"].lower()))
    return out


# A tool's "this is missing" and the entry of the protections table that can prove it wrong.
_REFUTED = {"android_root_detection": "root", "android_certificate_pinning": "pinning", "android_ssl_pinning": "pinning",
            "android_prevent_screenshot": "screenshots", "android_detect_tapjacking": "tapjacking", "android_tapjacking": "tapjacking"}


def problems(phases: list[PhaseResult], items: list[Item]) -> list[dict[str, Any]]:
    """Every problem once, without those that the protections table shows to be untrue."""
    present = {p["id"] for p in protections.load(phases) if p["state"] == protections.PRESENT}
    return combine([f for p in phases for f in p.findings if _REFUTED.get(f.id) not in present], items)


def extracted(phases: list[PhaseResult]) -> list[Item]:
    return identify.merge([Item(**i) for p in phases for i in p.extracted])


def build(target: Target | None, config: RunConfig, phases: list[PhaseResult], started: datetime,
          tools: dict[str, Any] | None = None, interrupted: bool = False) -> dict[str, Any]:
    items = extracted(phases)
    findings = problems(phases, items)
    counts = Counter(f["severity"] for f in findings)
    labels = Counter(f["owasp"] for f in findings if f["owasp"] and f["severity"] != "info")
    app, files = appfiles.load(config.run_dir) if target else ({}, {})
    if app.get("icon"):
        app["icon"] = _relative(app["icon"], config.run_dir)
    paths = {**files, **{k: v for p in phases for k, v in p.artifacts.items()}}
    previews = {}
    for kind, path in files.items():
        if kind in PREVIEW and (text := _read(path)):
            previews[kind] = {"name": Path(path).name, "text": mask(text, config)}
    return {
        "run": {
            "id": config.run_dir.name,
            "started_at": started.isoformat(timespec="seconds"),
            "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tool_version": f"argus/{__version__}",
            "authorization_confirmed": config.authorized,
            "dynamic": config.dynamic, "offline": config.offline, "interrupted": interrupted,
            "redacted": config.redact,
            "backend_versions": {p.id: p.version for p in phases if p.version},
        },
        "target": target.to_dict() if target else {"type": "skipped_by_user"},
        "app": app,
        "summary": {s: counts.get(s, 0) for s in SEVERITIES},
        "owasp": [{"id": k, "name": v, "count": labels.get(k, 0)} for k, v in owasp.TOP10.items()],
        "statuses": dict(Counter(p.status.value for p in phases)),
        "facts": {k: v for p in phases for k, v in p.facts.items()},
        "phases": [{**{k: v for k, v in p.to_dict().items() if k not in ("findings", "extracted")},
                    "license": getattr((tools or {}).get(p.id), "license", ""),
                    "commercial": getattr((tools or {}).get(p.id), "commercial", False)} for p in phases],
        "findings": findings,
        "protections": protections.load(phases) if target else [],
        "categories": identify.listing(items),
        "extracted": [i.to_dict() for i in items],
        "files": {k: _relative(v, config.run_dir) for k, v in paths.items()},
        "previews": previews,
    }


def _relative(path: str, root: Path) -> str:
    return str(Path(path).relative_to(root)) if Path(path).is_relative_to(root) else path


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(PREVIEW_LIMIT)
    except OSError:
        return ""


def exit_code(data: dict[str, Any], fail_on: str = "high") -> int:
    if fail_on == "none":
        return 0
    worst = SEVERITIES[: SEVERITIES.index(fail_on) + 1]
    return 2 if any(data["summary"][s] for s in worst) else 0


# -- Markdown -----------------------------------------------------------------------------------------


def _cell(value: Any) -> str:
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(value if value is not None else "")).replace("\n", " ")
    return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", text)


def _code(value: str, limit: int = 1200) -> str:
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", value)
    text = text if len(text) <= limit else text[:limit] + " …"
    fence = "`" * (max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{' '.join(text.split())}{pad}{fence}"


def _reason(phase: dict[str, Any]) -> str:
    if phase["reason"]:
        return phase["reason"]
    return "" if phase["findings_count"] else "completed; no findings"


def _version(phase: dict[str, Any]) -> str:
    return (phase["version"] or "") + (" (outdated)" if phase["outdated"] else "")


def markdown(data: dict[str, Any]) -> str:
    target, run, summary = data["target"], data["run"], data["summary"]
    out = ["# Argus mobile security report", "", f"> {NOTICE}", "", "## Target", ""]
    if target["type"] == "skipped_by_user":
        out += ["No target was analyzed: the user chose to skip it.", ""]
    else:
        rows = [("File", Path(target["path"]).name), ("Type", target["type"].upper()), ("App ID", target["app_id"]),
                ("Version", target["version"]), ("Size", f"{target['size_bytes']:,} bytes"),
                ("MD5", target["md5"]), ("SHA-1", data["app"].get("sha1", "")), ("SHA-256", target["sha256"])]
        out += ["| | |", "|---|---|", *(f"| {k} | {_cell(v)} |" for k, v in rows), ""]
    out += ["## Summary", "", "| " + " | ".join(s.capitalize() for s in SEVERITIES) + " |", "|---" * 5 + "|",
            "| " + " | ".join(str(summary[s]) for s in SEVERITIES) + " |", ""]
    if run["interrupted"]:
        out += ["**This run was interrupted. The report covers the phases that finished.**", ""]
    out += [f"Started {run['started_at']}, finished {run['finished_at']}. "
            f"Authorization confirmed: {'yes' if run['authorization_confirmed'] else 'no'}. "
            f"Dynamic analysis: {'on' if run['dynamic'] else 'off'}. "
            f"Outside services: {'off' if run['offline'] else 'allowed'}.", ""]
    if any(r["count"] for r in data["owasp"]):
        out += ["### OWASP Mobile Top 10 (2024)", "", "| | Risk | Findings |", "|---|---|---|",
                *(f"| {r['id']} | {_cell(r['name'])} | {r['count']} |" for r in data["owasp"]), ""]
    if data["app"] or data["facts"]:
        app, signing = data["app"], data["app"].get("signing") or {}
        cert = next(iter(signing.get("certificates") or []), {})
        rows = [("Name", app.get("name")), ("Build", app.get("build")), ("Oldest system", app.get("min_os")), ("Built for", app.get("target_os")),
                ("Starts with", app.get("main")), ("Permissions", ", ".join(p["name"] for p in app.get("permissions") or [])),
                ("Signature schemes", ", ".join(signing.get("schemes") or [])), ("Certificate", cert.get("subject")),
                ("Certificate SHA-256", cert.get("sha256")), *data["facts"].items()]
        out += ["## App details", "", "| | |", "|---|---|", *(f"| {_cell(k)} | {_cell(v)} |" for k, v in rows if v not in (None, "")), ""]
    if data["protections"]:
        out += ["## Protections", "", "| Protection | State | Detail |", "|---|---|---|",
                *(f"| {_cell(p['name'])} | {p['state'].capitalize()} | {_cell(p['detail'])} |" for p in data["protections"]), ""]
    if data["categories"]:
        out += ["## Extracted data", ""]
        for category in data["categories"]:
            rows = [i for i in data["extracted"] if i["category"] == category["id"]]
            out += [f"### {category['name']} ({category['count']})", "", "| Value | What it is | Where |", "|---|---|---|"]
            for i in rows[:TABLE_ROWS]:
                what = " ".join(filter(None, (i["provider"], i["service"], f"stored as {i['name']}" if i["name"] else "")))
                sure = f" ({'best guess' if i['confidence'] == 'guess' else i['confidence']})" if what else ""
                out.append(f"| {_cell(i['value'][:200])} | {_cell(what + sure)}{'. ' if what and i['why'] else ''}{_cell(i['why'])} "
                           f"| {_cell(locations(i['locations'], 3))} |")
            if len(rows) > TABLE_ROWS:
                out += ["", f"{len(rows) - TABLE_ROWS} more are in report.json."]
            out.append("")
    out += ["## Findings", ""]
    if not data["findings"]:
        out += ["No findings.", ""]
    for severity in SEVERITIES:
        group = [f for f in data["findings"] if f["severity"] == severity]
        if not group:
            continue
        out += [f"### {severity.capitalize()} ({len(group)})", ""]
        for f in group:
            out += [f"#### {_cell(f['title'])}", "", f"- Source: {_cell(', '.join(f['tools']))} (`{f['id']}`)"]
            if text := f.get("impact") or f["description"]:
                out.append(f"- What it means: {_cell(text[:1500])}")
            if f["location"]:
                out.append(f"- Location: {_code(f['location'], 400)}")
            if f["evidence"]:
                out.append(f"- Evidence: {_code(f['evidence'])}")
            if refs := " · ".join(x for x in (owasp.name(f["owasp"]), f["masvs"], f["cwe"]) if x):
                out.append(f"- References: {_cell(refs)}")
            if f["recommendation"]:
                out.append(f"- Fix: {_cell(f['recommendation'])}")
            out.append("")
    out += ["## Phases", "", "| Phase | Status | Time | Findings | Version | Notes |", "|---|---|---|---|---|---|"]
    out += [f"| {_cell(p['name'])} | {p['status']} | {p['duration_s']}s | {p['findings_count']} | "
            f"{_cell(_version(p))} | {_cell('; '.join(filter(None, (_reason(p), *p['attempts']))))} |" for p in data["phases"]]
    out.append("")
    if run["backend_versions"]:
        out += ["## Tool versions", "", "| Tool | Version | License |", "|---|---|---|"]
        out += [f"| {_cell(p['name'])} | {_cell(_version(p))} | {_cell(p['license'])}"
                f"{' (commercial)' if p['commercial'] else ''} |" for p in data["phases"] if p["version"]]
        out.append("")
    artifacts = [(p["name"], path) for p in data["phases"] for path in p["artifacts"].values()]
    if artifacts:
        out += ["## Raw output", "", "Tool output is not redacted. Treat this folder as confidential.", "",
                *(f"- {_cell(n)}: {_code(p, 400)}" for n, p in artifacts), ""]
    return "\n".join(out)


# -- SARIF --------------------------------------------------------------------------------------------


def sarif(data: dict[str, Any]) -> dict[str, Any]:
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    scores = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in data["findings"]:
        rule_id = f["id"] if f["id"].startswith("CHECK_") else f"{f['tool']}/{f['id']}"
        rules.setdefault(rule_id, {
            "id": rule_id, "shortDescription": {"text": f["title"]},
            "properties": {"security-severity": scores[f["severity"]], "masvs": f["masvs"], "owasp": f["owasp"], "tags": ["security"]},
        })
        first = f["location"].split(", ")[0]
        match = re.fullmatch(r"(.+?)(?::(\d+))?", first) if first else None
        uri = (match.group(1) if match else Path(data["target"].get("path", "target")).name).lstrip("/")
        physical: dict[str, Any] = {"artifactLocation": {"uri": re.sub(r"[^A-Za-z0-9._~/-]", lambda m: "".join(
            f"%{b:02X}" for b in m.group(0).encode()), uri)}}
        if match and match.group(2) and int(match.group(2)) > 0:
            physical["region"] = {"startLine": int(match.group(2))}
        text = f["title"] + (f": {f['evidence'][:500]}" if f["evidence"] else "")
        results.append({"ruleId": rule_id, "level": levels[f["severity"]], "message": {"text": text},
                        "locations": [{"physicalLocation": physical}],
                        "properties": {"masvs": f["masvs"], "severity": f["severity"], "tool": f["tool"]}})
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Argus", "version": __version__,
                                      "informationUri": "https://github.com/onlineanas/argus",
                                      "rules": list(rules.values())}},
                  "results": results}],
    }


def write(data: dict[str, Any], run_dir: Path, formats: list[str]) -> list[Path]:
    """Markdown is always written; the others are optional."""
    texts = {"md": lambda: markdown(data), "html": lambda: report_html.render(data, run_dir, NOTICE),
             "json": lambda: json.dumps(data, indent=2, ensure_ascii=False),
             "sarif": lambda: json.dumps(sarif(data), indent=2)}
    paths = []
    for name in ("md", "html", "json", "sarif"):
        if name == "md" or name in formats:
            path = run_dir / f"report.{name}"
            write_atomic(path, texts[name]().encode("utf-8", "replace").decode())
            paths.append(path)
    return paths
