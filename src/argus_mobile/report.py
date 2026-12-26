"""Write one report, in Markdown, HTML, JSON and SARIF, from the finished phases."""

from __future__ import annotations

import html
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .manager import write_atomic
from .model import SEVERITIES, PhaseResult, RunConfig, Target

NOTICE = ("Authorized testing only. Findings are leads for a person to confirm, not proof of a vulnerability. "
          "Secret matches in particular are candidates.")


def build(target: Target | None, config: RunConfig, phases: list[PhaseResult], started: datetime,
          tools: dict[str, Any] | None = None, interrupted: bool = False) -> dict[str, Any]:
    findings = [f for p in phases for f in p.findings]
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.tool, f.id))
    counts = Counter(f.severity for f in findings)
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
        "summary": {s: counts.get(s, 0) for s in SEVERITIES},
        "statuses": dict(Counter(p.status.value for p in phases)),
        "facts": {k: v for p in phases for k, v in p.facts.items()},
        "phases": [{**{k: v for k, v in p.to_dict().items() if k != "findings"}, "license": getattr((tools or {}).get(p.id), "license", ""),
                    "commercial": getattr((tools or {}).get(p.id), "commercial", False)} for p in phases],
        "findings": [vars(f) for f in findings],
    }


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
                ("SHA-256", target["sha256"])]
        out += ["| | |", "|---|---|", *(f"| {k} | {_cell(v)} |" for k, v in rows), ""]
    out += ["## Summary", "", "| " + " | ".join(s.capitalize() for s in SEVERITIES) + " |", "|---" * 5 + "|",
            "| " + " | ".join(str(summary[s]) for s in SEVERITIES) + " |", ""]
    if run["interrupted"]:
        out += ["**This run was interrupted. The report covers the phases that finished.**", ""]
    out += [f"Started {run['started_at']}, finished {run['finished_at']}. "
            f"Authorization confirmed: {'yes' if run['authorization_confirmed'] else 'no'}. "
            f"Dynamic analysis: {'on' if run['dynamic'] else 'off'}. "
            f"Outside services: {'off' if run['offline'] else 'allowed'}.", ""]
    out += ["## Phases", "", "| Phase | Status | Time | Findings | Version | Reason |", "|---|---|---|---|---|---|"]
    out += [f"| {_cell(p['name'])} | {p['status']} | {p['duration_s']}s | {p['findings_count']} | "
            f"{_cell(_version(p))} | {_cell(_reason(p))} |" for p in data["phases"]]
    out.append("")
    if data["facts"]:
        out += ["## About the app", "", "| | |", "|---|---|",
                *(f"| {_cell(k)} | {_cell(v)} |" for k, v in data["facts"].items()), ""]
    out += ["## Findings", ""]
    if not data["findings"]:
        out += ["No findings.", ""]
    for severity in SEVERITIES:
        group = [f for f in data["findings"] if f["severity"] == severity]
        if not group:
            continue
        out += [f"### {severity.capitalize()} ({len(group)})", ""]
        for f in group:
            out += [f"#### {_cell(f['title'])}", "", f"- Source: {_cell(f['tool'])} (`{f['id']}`)"]
            if f["location"]:
                out.append(f"- Location: {_code(f['location'], 400)}")
            if f["evidence"]:
                out.append(f"- Evidence: {_code(f['evidence'])}")
            if refs := " · ".join(x for x in (f["masvs"], f["cwe"]) if x):
                out.append(f"- References: {_cell(refs)}")
            if f["description"]:
                out.append(f"- Detail: {_cell(f['description'][:1500])}")
            if f["recommendation"]:
                out.append(f"- Fix: {_cell(f['recommendation'])}")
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


# -- HTML ---------------------------------------------------------------------------------------------

_CSS = """
:root{--bg:#fff;--fg:#1c2430;--mute:#5d6877;--line:#dde2e8;--card:#f6f8fa;--critical:#a3123a;--high:#c2410c;
--medium:#946200;--low:#1d6fa5;--info:#5d6877;--ok:#1a7f4b}
@media(prefers-color-scheme:dark){:root{--bg:#12161c;--fg:#e4e9ef;--mute:#9aa6b4;--line:#2c343f;--card:#1a2028;
--critical:#ff7a98;--high:#ff9a62;--medium:#e6b84d;--low:#6fbdf0;--info:#9aa6b4;--ok:#5fd394}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 20px 64px}h1{font-size:26px;margin:0 0 4px}
h2{font-size:19px;margin:36px 0 12px}.mute{color:var(--mute)}.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:7px 10px;
border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--mute);font-weight:600}
td.k{color:var(--mute);width:190px}td{overflow-wrap:anywhere}td.n{white-space:nowrap}
.counts{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}.counts label{border:1px solid var(--line);
border-radius:8px;padding:12px;cursor:pointer;background:var(--card)}.counts b{display:block;font-size:26px;line-height:1.1}
.counts input{accent-color:currentColor;margin:0 4px 0 0}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
.info{color:var(--info)}.SUCCESS{color:var(--ok)}.FAILED,.TIMEOUT{color:var(--high)}.SKIPPED,.DISABLED{color:var(--mute)}
details{border:1px solid var(--line);border-radius:8px;margin:8px 0;background:var(--card)}
summary{padding:10px 14px;cursor:pointer;font-weight:600}summary .mute{font-weight:400}
.body{padding:0 14px 12px}.body p{margin:6px 0}code{font:13px/1.45 ui-monospace,monospace;overflow-wrap:anywhere}
.notice{border:1px solid var(--line);border-radius:8px;padding:10px 14px;margin:18px 0}
#q{width:100%;padding:9px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--fg);font:inherit;margin:0 0 10px}
@media(max-width:640px){.counts{grid-template-columns:repeat(2,1fr)}}
"""
_JS = """
const q=document.getElementById('q'),boxes=[...document.querySelectorAll('.counts input')];
function apply(){const on=new Set(boxes.filter(b=>b.checked).map(b=>b.value)),t=q.value.toLowerCase();
document.querySelectorAll('details[data-s]').forEach(d=>{d.hidden=!on.has(d.dataset.s)||!d.textContent.toLowerCase().includes(t)})}
q.addEventListener('input',apply);boxes.forEach(b=>b.addEventListener('change',apply));
"""


def html_report(data: dict[str, Any]) -> str:
    def e(value: Any) -> str:
        return html.escape(str(value if value is not None else ""), quote=True)

    target, run = data["target"], data["run"]
    title = target.get("app_id") or "no target"
    rows = [("File", Path(target["path"]).name), ("Type", target["type"].upper()), ("Version", target["version"]),
            ("Size", f"{target['size_bytes']:,} bytes"), ("SHA-256", target["sha256"])] if "path" in target else []
    rows += [("Started", run["started_at"]), ("Finished", run["finished_at"]),
             ("Authorization confirmed", "yes" if run["authorization_confirmed"] else "no"),
             ("Dynamic analysis", "on" if run["dynamic"] else "off"),
             ("Outside services", "off" if run["offline"] else "allowed"), *data["facts"].items()]
    counts = "".join(
        f'<label class="{s}"><b>{data["summary"][s]}</b><input type="checkbox" value="{s}" checked>{s.capitalize()}</label>'
        for s in SEVERITIES)
    phases = "".join(
        f'<tr><td>{e(p["name"])}</td><td class="n {p["status"]}">{p["status"]}</td><td class="n">{p["duration_s"]}s</td>'
        f'<td>{p["findings_count"]}</td><td class="n">{e(_version(p))}</td><td>{e(_reason(p))}</td></tr>'
        for p in data["phases"])
    items = []
    for f in data["findings"]:
        body = [f"<p>{e(f['description'][:3000])}</p>" if f["description"] else ""]
        for label, key in (("Location", "location"), ("Evidence", "evidence")):
            if f[key]:
                body.append(f"<p><span class=mute>{label}</span><br><code>{e(f[key][:3000])}</code></p>")
        if refs := " · ".join(x for x in (f["masvs"], f["cwe"], f["id"]) if x):
            body.append(f"<p class=mute>{e(refs)}</p>")
        if f["recommendation"]:
            body.append(f"<p><b>Fix:</b> {e(f['recommendation'])}</p>")
        items.append(
            f'<details data-s="{f["severity"]}"{" open" if f["severity"] == "critical" else ""}><summary>'
            f'<span class="{f["severity"]}">{f["severity"].capitalize()}</span> {e(f["title"])} '
            f'<span class=mute>{e(f["tool"])}</span></summary><div class=body>{"".join(body)}</div></details>')
    stopped = '<p class="notice high">This run was interrupted. Only finished phases are covered.</p>' if run["interrupted"] else ""
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'\">"
        f"<title>Argus report: {e(title)}</title><style>{_CSS}</style></head><body><main>"
        f"<h1>{e(title)}</h1><div class=mute>Argus mobile security report</div>"
        f"<p class=notice>{e(NOTICE)}</p>{stopped}<div class=counts>{counts}</div>"
        f"<h2>Findings</h2><input id=q type=search placeholder='Filter findings' aria-label='Filter findings'>"
        f"{''.join(items) or '<p>No findings.</p>'}"
        "<h2>Phases</h2><div class=scroll><table><tr><th>Phase<th>Status<th>Time<th>Findings<th>Version<th>Reason</tr>"
        f"{phases}</table></div><h2>About this run</h2><table>"
        f"{''.join(f'<tr><td class=k>{e(k)}</td><td>{e(v)}</td></tr>' for k, v in rows)}</table>"
        f"</main><script>{_JS}</script></body></html>")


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
            "properties": {"security-severity": scores[f["severity"]], "masvs": f["masvs"], "tags": ["security"]},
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
    texts = {"md": lambda: markdown(data), "html": lambda: html_report(data),
             "json": lambda: json.dumps(data, indent=2, ensure_ascii=False),
             "sarif": lambda: json.dumps(sarif(data), indent=2)}
    paths = []
    for name in ("md", "html", "json", "sarif"):
        if name == "md" or name in formats:
            path = run_dir / f"report.{name}"
            write_atomic(path, texts[name]().encode("utf-8", "replace").decode())
            paths.append(path)
    return paths
