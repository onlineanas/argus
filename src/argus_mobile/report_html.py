"""The HTML report: one file that opens anywhere, prints cleanly and loads nothing from outside."""

from __future__ import annotations

import base64
import html
from pathlib import Path
from typing import Any

from . import owasp
from .model import SEVERITIES

LOGO = ('<svg viewBox="0 0 32 32" width="22" height="22" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#0b6e75"/>'
        '<path d="M4.500 16S9 8.500 16 8.500 27.500 16 27.500 16 23 23.500 16 23.500 4.500 16 4.500 16Z" fill="none" stroke="#e8f6f4" '
        'stroke-width="2.200" stroke-linejoin="round"/><circle cx="16" cy="16" r="4.600" fill="#e8f6f4"/>'
        '<circle cx="16" cy="16" r="2" fill="#0b6e75"/></svg>')
# The same colours and shapes as the web interface (web/static/app.css).
_DARK = """--bg:#0c1314;--surface:#131c1d;--raised:#182324;--ink:#e2ebe9;--muted:#93a6a4;--line:#243132;--accent:#45bdb8;
--accent-soft:#15393a;--critical:#ff86a5;--high:#ff9f6b;--medium:#e8bc55;--low:#7cc3f0;--info:#a1b2b0;--ok:#63d399;
--critical-soft:#3b1524;--high-soft:#3a2013;--medium-soft:#352a10;--low-soft:#12303f;--info-soft:#202c2d;--ok-soft:#12331f;color-scheme:dark"""
_CSS = """
:root{--bg:#f2f5f5;--surface:#fff;--raised:#f8faf9;--ink:#13201f;--muted:#566766;--line:#d8e0df;--accent:#0b6e75;
--accent-soft:#dceeed;--critical:#9d1140;--high:#b8400a;--medium:#8a5b00;--low:#1b6796;--info:#5a6a6a;--ok:#17734a;
--critical-soft:#fbe3ea;--high-soft:#fdeadf;--medium-soft:#faefd3;--low-soft:#e1eff8;--info-soft:#e9eeed;--ok-soft:#dff2e8;
--mono:ui-monospace,"JetBrains Mono","SF Mono",Menlo,Consolas,"DejaVu Sans Mono",monospace;color-scheme:light}
@media screen and (prefers-color-scheme:dark){:root{""" + _DARK + """}}
*,*::before,*::after{box-sizing:border-box}html{scroll-padding-top:64px}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,"Segoe UI",Cantarell,"Noto Sans",sans-serif}
h1,h2,h3,p,dl,dd,ul,ol,pre{margin:0}h1{font-size:28px;line-height:1.2;letter-spacing:-.01em;text-wrap:balance}
h2{font-size:19px;line-height:1.3;margin-bottom:12px}h3{font-size:15px;margin:22px 0 8px}a{color:var(--accent)}
code,pre,.mono{font-family:var(--mono);font-size:.87em;overflow-wrap:anywhere}.muted{color:var(--muted)}.small{font-size:13px}
[hidden]{display:none!important}:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
main{max-width:1120px;margin:0 auto;padding:28px 28px 72px;display:grid;gap:36px;grid-template-columns:minmax(0,1fr)}
.top{display:flex;align-items:center;gap:10px;font-weight:650;color:var(--muted)}.top .when{margin-left:auto;font-weight:400}
.head{display:flex;gap:20px;align-items:center;flex-wrap:wrap;margin-top:26px}.icon{width:76px;height:76px;border-radius:17px;object-fit:contain;flex:none}
.icon.blank{display:grid;place-items:center;background:var(--accent-soft);color:var(--accent);font-size:30px;font-weight:650}
.who{flex:1 1 320px;min-width:0;display:grid;gap:3px}
nav{position:sticky;top:0;z-index:2;background:var(--bg);border-bottom:1px solid var(--line);display:flex;gap:4px;overflow-x:auto;margin-bottom:-14px;scrollbar-width:none}
nav a{padding:11px 12px;color:var(--muted);text-decoration:none;font-weight:550;white-space:nowrap}nav a:hover{color:var(--accent)}
.panel{border:1px solid var(--line);border-radius:12px;background:var(--surface);overflow:hidden}.in{padding:16px 20px}
.lede{font-size:17px;line-height:1.55;max-width:72ch}.lede+.lede{margin-top:10px}
.notice{padding:11px 16px;border-radius:10px;background:var(--info-soft);margin-top:16px}.notice.bad{background:var(--high-soft);color:var(--high)}
.strip{display:grid;grid-template-columns:repeat(5,1fr);margin-top:20px}.strip label{display:flex;align-items:baseline;gap:9px;padding:14px 20px;
border-right:1px solid var(--line);cursor:pointer}.strip label:last-child{border-right:0}.strip b{font-size:30px;line-height:1.1;font-weight:650;
font-variant-numeric:tabular-nums}.strip input{margin-left:auto;accent-color:var(--accent)}.strip .none{color:var(--muted)}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
.pill{display:inline-block;padding:1px 9px;border-radius:20px;background:var(--info-soft);color:var(--info);font-size:12.5px;font-weight:600;white-space:nowrap}
.pill.critical{background:var(--critical-soft);color:var(--critical)}.pill.high,.pill.FAILED,.pill.TIMEOUT{background:var(--high-soft);color:var(--high)}
.pill.medium{background:var(--medium-soft);color:var(--medium)}.pill.low{background:var(--low-soft);color:var(--low)}
.pill.SUCCESS{background:var(--ok-soft);color:var(--ok)}.pill.ref{background:var(--accent-soft);color:var(--accent)}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{padding:9px 20px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line)}
tr:last-child>td,tr:last-child>th{border-bottom:0}thead th{font-size:13px;color:var(--muted);font-weight:550;white-space:nowrap}
td{overflow-wrap:anywhere}td.tight,th.tight{white-space:nowrap;width:1%}table.pairs th{width:210px;color:var(--muted);font-weight:500}
.found{table-layout:fixed}.found th:nth-child(1){width:30%}.found th:nth-child(3){width:30%}.star td:first-child{box-shadow:inset 3px 0 var(--accent)}
.look{list-style:none;padding:0}.look li{display:grid;grid-template-columns:86px minmax(0,1fr);gap:4px 14px;padding:12px 20px;border-bottom:1px solid var(--line)}
.look li:last-child{border-bottom:0}.look strong{font-weight:600}.look .muted{grid-column:2}
.owasp{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))}.owasp button{display:flex;gap:12px;align-items:baseline;padding:10px 20px;border:0;
border-bottom:1px solid var(--line);background:none;color:inherit;font:inherit;text-align:left;cursor:pointer}.owasp button:nth-child(odd){border-right:1px solid var(--line)}
.owasp button:nth-last-child(-n+2){border-bottom:0}.owasp button:hover{background:var(--raised)}.owasp button[aria-pressed=true]{background:var(--accent-soft)}
.owasp .m{width:34px;color:var(--accent);font-weight:650}.owasp b{margin-left:auto;font-variant-numeric:tabular-nums}.owasp .zero{color:var(--muted);font-weight:400}
.owasp .zero b{font-weight:400}
details.f,details.g{border:1px solid var(--line);border-radius:12px;background:var(--surface);margin-bottom:8px;overflow:hidden}
summary{display:flex;gap:12px;align-items:baseline;padding:11px 20px;cursor:pointer;list-style:none}summary::-webkit-details-marker{display:none}
summary::after{content:"";width:7px;height:7px;border:solid var(--muted);border-width:0 2px 2px 0;transform:rotate(45deg);margin-left:4px;flex:none;align-self:center}
details[open]>summary::after{transform:rotate(-135deg)}summary:hover{background:var(--raised)}summary .t{flex:1;font-weight:600;min-width:0;overflow-wrap:anywhere}
summary .by{font-size:13px;color:var(--muted);max-width:34%;text-align:right}.f>summary .pill:first-child{min-width:72px;text-align:center}
.f dl{display:grid;grid-template-columns:130px minmax(0,1fr);gap:10px 16px;padding:6px 20px 18px}.f dt{color:var(--muted)}.f dl code{white-space:pre-wrap}
.bar{display:flex;gap:10px;margin-bottom:12px;flex-wrap:wrap}.bar input{flex:1 1 260px;min-height:38px;padding:6px 12px;border:1px solid var(--line);
border-radius:8px;background:var(--surface);color:inherit;font:inherit}
pre.file{max-height:520px;overflow:auto;padding:14px 20px;border-top:1px solid var(--line);font-size:12.5px;line-height:1.5;tab-size:4}
.tag{display:inline-block;margin:0 6px 6px 0;padding:1px 9px;border:1px solid var(--line);border-radius:7px;font:12.5px/1.6 var(--mono)}
.tag.dangerous,.tag.special{border-color:var(--medium);color:var(--medium)}
@media(max-width:760px){main{padding:18px 16px 56px}.strip{grid-template-columns:repeat(2,1fr)}.strip label{border-bottom:1px solid var(--line)}
.owasp{grid-template-columns:minmax(0,1fr)}.owasp button{border-right:0!important;border-bottom:1px solid var(--line)!important}
.f dl{grid-template-columns:minmax(0,1fr);gap:2px}.f dd{margin-bottom:10px}table.pairs th{width:120px}th,td{padding:8px 14px}summary .by{display:none}}
@media print{@page{margin:16mm 13mm}body{background:#fff;font-size:10.5pt}nav,.bar,.strip input,summary::after{display:none!important}main{padding:0;max-width:none;gap:22px}
.panel,details.f,details.g{break-inside:avoid-page;overflow:visible}details.g{break-inside:auto}tr,.look li{break-inside:avoid}h2,h3{break-after:avoid}
pre.file{max-height:none;white-space:pre-wrap}}
"""
_JS = """
const q=document.getElementById('q'),boxes=[...document.querySelectorAll('.strip input')],risks=[...document.querySelectorAll('.owasp button')];
const all=[...document.querySelectorAll('details.f')],none=document.getElementById('none');
function apply(){const on=new Set(boxes.filter(b=>b.checked).map(b=>b.value)),t=q.value.toLowerCase(),r=risks.find(b=>b.ariaPressed==='true');
let n=0;for(const d of all){d.hidden=!on.has(d.dataset.s)||(r&&d.dataset.m!==r.value)||!d.textContent.toLowerCase().includes(t);n+=!d.hidden}
none.hidden=n>0}
q.addEventListener('input',apply);boxes.forEach(b=>b.addEventListener('change',apply));
risks.forEach(b=>b.addEventListener('click',()=>{const was=b.ariaPressed==='true';risks.forEach(x=>x.ariaPressed='false');b.ariaPressed=String(!was);
apply();if(!was)document.getElementById('findings').scrollIntoView()}));
let shut=[];addEventListener('beforeprint',()=>{shut=[...document.querySelectorAll('details:not([open])')];shut.forEach(d=>d.open=true)});
addEventListener('afterprint',()=>shut.forEach(d=>d.open=false));
"""
SHOWN_FIRST = 10
_KNOWN = {"Minimum SDK", "Target SDK", "Architectures", "Permissions", "Signature schemes"}  # facts the package details also give


_STATE = {"present": "SUCCESS", "missing": "high"}


def e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def _pairs(rows: list[tuple[str, Any]]) -> str:
    """Values arrive escaped: some hold markup."""
    return "<table class=pairs>" + "".join(f"<tr><th scope=row>{e(k)}</th><td>{v}</td></tr>" for k, v in rows if v not in ("", None)) + "</table>"


def _plural(count: int, one: str, many: str = "") -> str:
    return f"{count} {one if count == 1 else many or one + 's'}"


def _icon(data: dict[str, Any], run_dir: Path | None) -> str:
    app = data["app"]
    name = app.get("name") or data["target"].get("app_id") or "?"
    if run_dir and app.get("icon"):
        path = run_dir / app["icon"]
        kind = path.suffix[1:]
        if kind in ("png", "jpeg", "webp") and path.is_file() and path.stat().st_size < 1 << 20:
            return f'<img class=icon alt="" src="data:image/{kind};base64,{base64.b64encode(path.read_bytes()).decode()}">'
    return f'<div class="icon blank" aria-hidden=true>{e(name[:1].upper())}</div>'


def _summary(data: dict[str, Any]) -> str:
    counts, phases = data["summary"], data["phases"]
    ran = sum(p["status"] == "SUCCESS" for p in phases)
    total = sum(counts[s] for s in SEVERITIES if s != "info")
    worst = next((s for s in SEVERITIES if counts[s]), None)
    name = data["app"].get("name") or data["target"].get("app_id") or "the file"
    text = [f"Argus ran {_plural(ran, 'check')} on <b>{e(name)}</b> and reports {_plural(total, 'possible issue')}."]
    if worst and worst != "info":
        text.append(f"The most serious {'is' if counts[worst] == 1 else 'are'} rated <b class={worst}>{worst}</b>.")
    top = [f for f in data["owasp"] if f["count"]]
    if top:
        first = sorted(top, key=lambda f: -f["count"])[:2]
        text.append("Most fall under " + " and ".join(f"{e(f['name'])} ({f['id']})" for f in first) + ".")
    secrets = sum(1 for i in data["extracted"] if i["secret"] and i["interesting"])
    if secrets:
        text.append(f"{_plural(secrets, 'password, key or token deserves', 'passwords, keys or tokens deserve')} a look first.")
    problems = [p["name"] for p in phases if p["status"] in ("FAILED", "TIMEOUT")]
    note = f'<p class="notice bad">These checks did not finish, so their results are missing: {e(", ".join(problems))}.</p>' if problems else ""
    return f"<p class=lede>{' '.join(text)}</p>{note}"


def _look_first(data: dict[str, Any]) -> str:
    rows, seen = [], set()
    for f in data["findings"]:
        if f["interesting"]:
            seen.add(f["ref"])
            detail = f.get("impact") or f["description"] or f["evidence"]
            rows.append((SEVERITIES.index(f["severity"]), f["severity"], e(f["title"]), e(detail[:220])))
    for i in data["extracted"]:
        if i["interesting"] and (not i["ref"] or i["ref"] not in seen) and i["category"] not in ("url",):
            label = {"username": "User name", "domain": "Domain", "ip": "IP address"}.get(i["category"], i["service"] or i["category"])
            rows.append((SEVERITIES.index(i["severity"]), i["severity"], f"{e(label)}: <code>{e(i['value'])}</code>", e(i["why"])))
    rows.sort(key=lambda r: r[0])
    if not rows:
        return ""
    items = "".join(f'<li><span><span class="pill {s}">{s}</span></span><strong>{t}</strong><span class="muted small">{d}</span></li>'
                    for _n, s, t, d in rows[:SHOWN_FIRST])
    return f"<section id=first><h2>Look at these first</h2><ul class='panel look'>{items}</ul></section>"


def _app(data: dict[str, Any]) -> str:
    app, target = data["app"], data["target"]
    rows: list[tuple[str, Any]] = [
        ("File", e(Path(target["path"]).name)), ("Size", f"{target['size_bytes'] / 1e6:,.1f} MB ({target['size_bytes']:,} bytes)"),
        ("Package" if target["platform"] == "android" else "Bundle ID", f"<code>{e(target['app_id'])}</code>"),
        ("Version", e(target["version"]) + (f" (build {e(app['build'])})" if app.get("build") else "")),
        ("Oldest system", e(app.get("min_os", ""))), ("Built for", e(app.get("target_os", ""))),
        ("Starts with", f"<code>{e(app['main'])}</code>" if app.get("main") else ""),
        *((n, f"<code>{e(v)}</code>") for n, v in (("MD5", target["md5"]), ("SHA-1", app.get("sha1", "")), ("SHA-256", target["sha256"])) if v)]
    if app.get("components"):
        names = {"activity": ("activity", "activities"), "activity-alias": ("activity alias", "activity aliases")}
        lines = []
        for kind, parts in app["components"].items():
            exported = sum(c["exported"] for c in parts)
            if parts:
                lines.append(_plural(len(parts), *names.get(kind, (kind,))) + (f", {exported} open to other apps" if exported else ""))
        rows.append(("Components", "<br>".join(map(e, lines))))
    for label, key in (("Native code for", "abis"), ("Native libraries", "libraries"), ("URL schemes", "url_schemes")):
        if app.get(key):
            shown = app[key][:20]
            rows.append((label, e(", ".join(shown)) + (f" and {len(app[key]) - 20} more" if len(app[key]) > 20 else "")))
    rows += [(k, e(v)) for k, v in data["facts"].items() if not app or k not in _KNOWN]
    out = [f"<section id=app><h2>App details</h2><div class=panel>{_pairs(rows)}</div>"]
    signing = app.get("signing") or {}
    signed: list[tuple[str, Any]] = [("Signature schemes", e(", ".join(signing.get("schemes") or []))), ("Profile", e(signing.get("profile", ""))),
                                     ("Team", e(signing.get("team", ""))), ("Entitlements", e(", ".join(signing.get("entitlements") or [])))]
    for cert in signing.get("certificates") or []:
        signed += [("Certificate of", e(cert.get("subject", ""))), ("Issued by", e(cert.get("issuer", ""))),
                   ("Valid", f"{e(cert['valid_from'])} to {e(cert['valid_to'])}" if cert.get("valid_to") else ""),
                   ("Key", e(" ".join(filter(None, (cert.get("key"), cert.get("signature")))))),
                   ("Fingerprints", f"SHA-1 <code>{e(cert['sha1'])}</code><br>SHA-256 <code>{e(cert['sha256'])}</code>")]
    if any(v for _k, v in signed):
        out.append(f"<h3>Signature</h3><div class=panel>{_pairs(signed)}</div>")
    if permissions := app.get("permissions"):
        tags = "".join(f'<span class="tag {e(p["level"])}" title="{e(p.get("reason") or p["level"])}">'
                       f'{e(p["name"].removeprefix("android.permission."))}</span>' for p in permissions)
        risky = sum(p["level"] in ("dangerous", "special") for p in permissions)
        out.append(f"<h3>Permissions <span class=muted>{len(permissions)}, of which {risky} reach private data or powerful functions</span></h3>"
                   f"<div class='panel in'>{tags}</div>")
    return "".join(out) + "</section>"


def _extracted(data: dict[str, Any]) -> str:
    if not data["categories"]:
        return ""
    out = ["<section id=data><h2>Extracted data</h2>"]
    quiet = ("url", "domain", "other")
    for category in data["categories"]:
        rows = []
        for i in data["extracted"]:
            if i["category"] != category["id"]:
                continue
            what = " ".join(filter(None, (i["provider"], i["service"])))
            told = [f"<b>{e(what)}</b>" if what else "", f"stored as <code>{e(i['name'])}</code>" if i["name"] else ""]
            sure = {"likely": " <span class=pill>likely</span>", "guess": " <span class=pill>best guess</span>"}.get(i["confidence"], "") if what else ""
            why = f"<div class='muted small'>{e(i['why'])}</div>" if i["why"] else ""
            places = "<br>".join(e(p) for p in i["locations"][:3]) + (f"<br>and {len(i['locations']) - 3} more" if len(i["locations"]) > 3 else "")
            rows.append(f"<tr{' class=star' if i['interesting'] else ''}><td><code>{e(i['value'][:300])}</code></td>"
                        f"<td>{', '.join(filter(None, told))}{sure}{why}</td><td class=small>{places}</td></tr>")
        shown = " open" if category["id"] not in quiet and len(rows) <= 25 else ""
        out.append(f"<details class=g{shown}><summary><span class=t>{e(category['name'])}</span><span class=pill>{category['count']}</span></summary>"
                   f"<table class=found><thead><tr><th>Value<th>What it is<th>Where</tr></thead>{''.join(rows)}</table></details>")
    hidden = " Secrets are shortened; a run with <code>--no-redact</code> shows them in full." if data["run"]["redacted"] else ""
    out.append(f"<p class='muted small'>A line on the left marks what deserves a look first.{hidden}</p></section>")
    return "".join(out)


def _finding(f: dict[str, Any]) -> str:
    rows = [("What it means", e((f.get("impact") or f["description"])[:3000])),
            ("Details", e(f["description"][:3000]) if f.get("impact") and f["description"] != f["impact"] else ""),
            ("Where", f"<code>{e(f['location'][:3000])}</code>" if f["location"] else ""),
            ("Evidence", f"<code>{e(f['evidence'][:3000])}</code>" if f["evidence"] else ""),
            ("How to fix it", e(f["recommendation"]))]
    if len(f.get("sources") or []) > 1:
        rows.append(("Reported by", "<br>".join(
            f"<b>{e(s['tool'])}</b>: {e(s['title'])} <span class=muted>({s['severity']})</span>" for s in f["sources"][:20])))
    refs = " ".join(f"<span class='pill ref'>{e(r)}</span>" for r in (owasp.name(f["owasp"]), f["masvs"], f["cwe"]) if r)
    rows += [("References", refs), ("Rule", f"<code>{e(f['tool'])}/{e(f['id'])}</code>")]
    body = "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows if v)
    return (f'<details class=f data-s="{f["severity"]}" data-m="{e(f["owasp"])}"{" open" if f["severity"] == "critical" else ""}><summary>'
            f'<span class="pill {f["severity"]}">{f["severity"]}</span><span class=t>{e(f["title"])}</span>'
            f'<span class=by>{e(", ".join(f["tools"]))}</span></summary><dl>{body}</dl></details>')


def _phases(data: dict[str, Any]) -> str:
    def row(p: dict[str, Any]) -> str:
        reason = e(p["reason"]) if p["reason"] else "" if p["findings_count"] else "nothing to report"
        tried = "".join(f"<div class='muted small'>{e(a)}</div>" for a in p["attempts"])
        found = _plural(p["findings_count"], "result") if p["findings_count"] else ""
        return (f'<tr><td>{e(p["name"])}</td><td class=tight><span class="pill {p["status"]}">{p["status"].lower()}</span></td>'
                f'<td class=tight>{p["duration_s"]} s</td><td class=tight>{e(p["version"] or "")}{" (outdated)" if p["outdated"] else ""}</td>'
                f"<td>{found}{reason}{tried}</td></tr>")

    head = "<thead><tr><th>Check<th>Result<th>Time<th>Version<th>Notes</tr></thead>"
    ran = [p for p in data["phases"] if p["status"] not in ("SKIPPED", "DISABLED")]
    left = [p for p in data["phases"] if p["status"] in ("SKIPPED", "DISABLED")]
    out = [f"<section id=method><h2>How this was tested</h2><div class='panel scroll'><table>{head}{''.join(map(row, ran))}</table></div>"]
    if left:
        rows = "".join(f"<tr><td>{e(p['name'])}</td><td>{e(p['reason'])}</td></tr>" for p in left)
        out.append(f"<h3></h3><details class=g><summary><span class=t>Checks that did not run</span><span class=pill>{len(left)}</span></summary>"
                   f"<table>{rows}</table></details>")
    run = data["run"]
    out.append("<h3>This run</h3><div class=panel>" + _pairs([
        ("Started", e(run["started_at"])), ("Finished", e(run["finished_at"])), ("Program", e(run["tool_version"])),
        ("Permission to test", "confirmed" if run["authorization_confirmed"] else "not confirmed"),
        ("Tests on a device", "on" if run["dynamic"] else "off"), ("Outside services", "off" if run["offline"] else "allowed"),
        ("Secrets in this report", "shortened" if run["redacted"] else "shown in full")]) + "</div></section>")
    return "".join(out)


def _protections(data: dict[str, Any]) -> str:
    rows = "".join(f"<tr><th scope=row>{e(p['name'])}</th><td class=tight><span class='pill {_STATE.get(p['state'], '')}'>{e(p['state'].capitalize())}</span></td>"
                   f"<td class=muted>{e(p['detail'])}</td></tr>" for p in data["protections"])
    return (f"<section id=protections><h2>Protections</h2><div class='panel scroll'><table>{rows}</table></div><p class='muted small in'>Judged from the "
            "file. Unknown means that this scan could not tell.</p></section>") if rows else ""


def render(data: dict[str, Any], run_dir: Path | None = None, notice: str = "") -> str:
    target, run, app = data["target"], data["run"], data["app"]
    analyzed = "path" in target
    name = app.get("name") or target.get("app_id") or "No target"
    kind = {"apk": "Android app", "ipa": "iOS app"}.get(target["type"], "File")
    counts = "".join(
        f'<label class="{s if data["summary"][s] else "none"}"><b>{data["summary"][s]}</b> {s.capitalize()}'
        f'<input type=checkbox value={s} checked aria-label="Show {s} findings"></label>' for s in SEVERITIES)
    stopped = '<p class="notice bad">This run was interrupted. Only finished checks are covered.</p>' if run["interrupted"] else ""
    risks = "".join(f'<button type=button value={r["id"]} aria-pressed=false{"" if r["count"] else " class=zero"}><span class=m>{r["id"]}</span>'
                    f'<span>{e(r["name"])}</span><b>{r["count"]}</b></button>' for r in data["owasp"])
    previews = "".join(f"<details class=g><summary><span class=t>{e(p['name'])}</span></summary><pre class=file tabindex=0>{e(p['text'])}</pre></details>"
                       for p in data["previews"].values())
    sections = [("first", "Look first"), ("app", "App details"), ("protections", "Protections"), ("data", "Extracted data"), ("findings", "Findings")]
    parts = {"first": _look_first(data), "app": _app(data) if analyzed else "", "protections": _protections(data), "data": _extracted(data)}
    links = "".join(f"<a href=#{i}>{t}</a>" for i, t in [*sections, *([("files", "Configuration files")] if previews else []),
                                                         ("method", "How this was tested")] if parts.get(i, "x"))
    findings = "".join(map(_finding, data["findings"])) or "<p class='panel in'>No findings.</p>"
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'\">"
        f"<title>{e(name)}: mobile app security report</title><style>{_CSS}</style></head><body><main>"
        f"<header><div class=top>{LOGO} Mobile app security report<span class='when small'>{e(run['started_at'][:10])}</span></div>"
        f"<div class=head>{_icon(data, run_dir)}<div class=who><h1>{e(name)}</h1><code class=muted>{e(target.get('app_id', ''))}</code>"
        f"<span class=muted>{kind}{', version ' + e(target['version']) if target.get('version') else ''}</span></div></div></header>"
        f"<nav aria-label=Sections>{links}</nav>"
        f"<section id=summary><h2>Summary</h2>{_summary(data) if analyzed else '<p class=lede>No app was analyzed.</p>'}{stopped}"
        f"<div class='panel strip'>{counts}</div>"
        f"<h3>By OWASP Mobile Top 10 (2024)</h3><div class='panel owasp'>{risks}</div>"
        f"<p class='notice small'>{e(notice)}</p></section>"
        f"{parts['first']}{parts['app']}{parts['protections']}{parts['data']}"
        "<section id=findings><h2>Findings</h2><div class=bar><input id=q type=search placeholder='Search titles, files, tools or references' "
        f"aria-label='Search findings'></div>{findings}<p id=none class='panel in' hidden>Nothing matches these filters.</p></section>"
        f"{f'<section id=files><h2>Configuration files</h2>{previews}</section>' if previews else ''}{_phases(data)}"
        f"</main><script>{_JS}</script></body></html>")
