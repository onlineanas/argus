"""MobSF, driven through its REST API. By default a server on this machine."""

from __future__ import annotations

import json
import re

from .. import identify
from ..http import Service, is_local
from ..model import Finding, PhaseResult, PhaseSkipped, RunConfig, Skip, Target, ToolError
from .base import Tool
from .common import is_library, locations

LEVELS = {"high": "high", "warning": "medium", "info": "info", "hotspot": "info"}
EXTRA_TIME = 5


def slug(text: str) -> str:
    text = re.sub(r"\[.*?\]|\(.*?\)|\d[\d.\-]*", " ", text)
    return "mobsf-" + "-".join(re.findall(r"[a-z]+", text.lower())[:8])


class Mobsf(Tool):
    id = "mobsf"
    name = "MobSF"
    platforms = ("android", "ios")
    tier = "mobsf"
    license = "GPL-3.0"
    url = "https://github.com/MobSF/Mobile-Security-Framework-MobSF"
    latest = "github:MobSF/Mobile-Security-Framework-MobSF"
    summary = "Broad static analysis on a MobSF server"
    timeout = 900
    api_key = "mobsf"

    def install_hint(self) -> str:
        return "argus mobsf start"

    def uses_network(self, config: RunConfig) -> bool:
        return not is_local(config.mobsf_url)

    def service(self, config: RunConfig, timeout: float) -> Service:
        return Service("MobSF", config.mobsf_url, {"X-Mobsf-Api-Key": config.api_keys.get("mobsf", "")}, timeout)

    def precheck(self, target: Target, config: RunConfig) -> None:
        try:
            self.service(config, 10).call("GET", "/api/v1/scans")
        except ToolError as exc:
            if "cannot be reached" in str(exc):
                raise PhaseSkipped(f"no MobSF server answers at {config.mobsf_url}; start one with: argus mobsf start",
                                   Skip.TOOL_MISSING) from exc
            raise

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        api = self.service(config, timeout)
        name = "target.apk" if target.platform == "android" else "target.ipa"

        def scan(**extra: str):
            def way(limit: float) -> dict[str, str]:
                server = self.service(config, limit)
                found = {"hash": server.call("POST", "/api/v1/upload", upload=("file", target.path, name))["hash"]}
                server.call("POST", "/api/v1/scan", form={**found, **extra})
                return found

            return way

        file_hash = self.first_working(timeout, (("upload and scan", scan()), ("scan again from the start", scan(re_scan="1"))))
        report = api.call("POST", "/api/v1/report_json", form=file_hash)
        score = api.call("POST", "/api/v1/scorecard", form=file_hash)
        work = config.workdir(self.id)
        path = work / "report.json"
        path.write_text(json.dumps(report, indent=1), encoding="utf-8")
        facts = {"MobSF security score": f"{score.get('security_score', '?')} of 100"}
        if trackers := (report.get("trackers") or {}).get("detected_trackers"):
            facts["Trackers"] = str(trackers)
        return self.result(findings=self.findings(report, score), facts=facts, artifacts={"mobsf": str(path)},
                           version=re.sub(r"^v", "", str(report.get("version") or "")) or None)

    def findings(self, report: dict, score: dict) -> list[Finding]:
        # Code findings carry places and references only in the full report.
        code = report.get("code_analysis") or {}
        code = code.get("findings", code) if isinstance(code, dict) else {}
        details = {}
        for rule, item in code.items():
            if isinstance(item, dict) and isinstance(meta := item.get("metadata"), dict):
                details[meta.get("description")] = (rule, meta, item.get("files") or {})
        out: dict[str, Finding] = {}
        for level, severity in LEVELS.items():
            for item in score.get(level) or []:
                title, text = str(item.get("title", "")), str(item.get("description", ""))
                rule, meta, files = details.get(title) or details.get(text) or ("", {}, {})
                ident = f"mobsf-{rule}" if rule else slug(title)
                if ident in out and not rule:
                    out[ident].location = ", ".join(filter(None, (out[ident].location, self.subject(title))))
                    continue
                places = list(files) if isinstance(files, dict) else [f.get("file_path", "") for f in files]
                own = [p for p in places if not is_library(p)]
                out[ident] = Finding(
                    ident, title.split(" [android:")[0][:200], severity if own or not places else "info",
                    description=text if text != title else "", location=locations(own or places) or self.subject(title),
                    masvs=str(meta.get("masvs") or "").upper(), cwe=str(meta.get("cwe") or "").partition(":")[0],
                )
        for secret in report.get("secrets") or []:
            if identify.is_symbol(str(secret)):
                continue
            found = Finding("mobsf-secret", "Possible hardcoded secret", "low", evidence=str(secret)[:300], secret=True,
                            description="MobSF matched the name of this string or its shape. Many matches are harmless.")
            out[f"secret-{len(out)}"] = found
        return list(out.values())

    @staticmethod
    def subject(title: str) -> str:
        """The component a manifest finding is about."""
        match = re.search(r"\(([\w$]+(?:\.[\w$]+)+)\)", title)
        return match.group(1) if match else ""
