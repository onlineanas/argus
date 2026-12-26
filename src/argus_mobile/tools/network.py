"""Reputation services. Each sends at least the file's hash to a third party, so none runs without
--online (or the wizard's yes), and the file itself leaves only with --allow-upload as well."""

from __future__ import annotations

import time
from pathlib import Path
from typing import ClassVar

from ..http import Service
from ..model import Finding, PhaseResult, PhaseSkipped, RunConfig, Target, ToolError
from .base import Tool

DEFAULT_LIMIT = 32 << 20  # VirusTotal's plain upload endpoint stops here


class Reputation(Tool):
    platforms = ("android", "ios")
    tier = "network"
    network = True
    timeout = 300
    base: ClassVar[str] = ""

    def header(self, key: str) -> dict[str, str]:
        return {"Authorization": f"Token {key}"}

    def service(self, config: RunConfig, timeout: float) -> Service:
        return Service(self.name, self.base, self.header(config.api_keys[self.api_key]), timeout)

    def unknown(self, config: RunConfig, can_upload: bool = True) -> PhaseSkipped:
        hint = "; add --allow-upload to send it the file" if can_upload and not config.allow_upload else ""
        return PhaseSkipped(f"{self.name} has never seen this file{hint}")


class VirusTotal(Reputation):
    id = "virustotal"
    name = "VirusTotal"
    license = "commercial service"
    url = "https://docs.virustotal.com/reference/overview"
    summary = "What about 70 antivirus engines say about the file"
    timeout = 600
    api_key = "virustotal"
    base = "https://www.virustotal.com/api/v3"
    pause: ClassVar[float] = 20  # the free tier allows four requests a minute

    def header(self, key: str) -> dict[str, str]:
        return {"x-apikey": key}

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        api = self.service(config, timeout)
        known = api.call("GET", f"/files/{target.sha256}", missing_ok=True)
        if known:
            attributes = known["data"]["attributes"]
            return self.report(attributes.get("last_analysis_stats") or {}, attributes.get("last_analysis_results") or {})
        if not config.allow_upload:
            raise self.unknown(config)
        path = "/files"
        if target.size_bytes > DEFAULT_LIMIT:
            path = api.call("GET", "/files/upload_url")["data"]
        analysis = api.call("POST", path, upload=("file", target.path, "target"))["data"]["id"]
        while True:
            attributes = api.call("GET", f"/analyses/{analysis}")["data"]["attributes"]
            if attributes.get("status") == "completed":
                return self.report(attributes.get("stats") or {}, attributes.get("results") or {})
            time.sleep(min(self.pause, api.deadline.left))

    def report(self, stats: dict, results: dict) -> PhaseResult:
        bad, unsure = stats.get("malicious", 0), stats.get("suspicious", 0)
        total = bad + unsure + stats.get("undetected", 0) + stats.get("harmless", 0)
        findings = []
        if bad or unsure:
            names = [f"{engine}: {r.get('result')}" for engine, r in results.items()
                     if r.get("category") in ("malicious", "suspicious")]
            findings.append(Finding(
                "virustotal-detections", "Antivirus engines flag this file", "high" if bad >= 3 else "medium",
                description="One or two detections are often false alarms." if bad < 3 else "",
                evidence=f"{bad + unsure} of {total} engines. {'; '.join(names[:10])}"))
        return self.result(findings=findings, facts={"VirusTotal": f"{bad} malicious, {unsure} suspicious, {total} engines"})


class Koodous(Reputation):
    id = "koodous"
    name = "Koodous"
    license = "commercial service"
    platforms = ("android",)
    url = "https://docs.koodous.com"
    summary = "Community malware verdict for the APK, by hash only"
    timeout = 60
    api_key = "koodous"
    base = "https://developer.koodous.com"

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        apk = self.service(config, timeout).call("GET", f"/apks/{target.sha256}/", missing_ok=True)
        if not apk:
            raise self.unknown(config, can_upload=False)
        detected = apk.get("is_detected", apk.get("detected"))
        findings = []
        if detected:
            findings.append(Finding("koodous-detected", "Koodous lists this file as malware", "high",
                                    evidence=f"rating {apk.get('rating', '?')}; tags: {', '.join(map(str, apk.get('tags') or [])) or 'none'}"))
        return self.result(findings=findings, facts={"Koodous": "detected" if detected else "not detected"})


class Pithus(Reputation):
    id = "pithus"
    name = "Pithus"
    license = "AGPL-3.0"
    platforms = ("android",)
    url = "https://github.com/Pithus/bazaar"
    summary = "Community threat intelligence for the APK"
    api_key = "pithus"
    base = "https://beta.pithus.org/api"
    pause: ClassVar[float] = 15

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        api = self.service(config, timeout)
        reply = api.call("GET", f"/report/{target.sha256}", missing_ok=True)
        if not reply:
            if not config.allow_upload:
                raise self.unknown(config)
            api.call("POST", "/apk/", upload=("apk", target.path, "target.apk"))
            while not reply:
                time.sleep(min(self.pause, api.deadline.left))
                reply = api.call("GET", f"/report/{target.sha256}", missing_ok=True)
        report = reply.get("report")
        if not isinstance(report, dict):
            raise ToolError("Pithus sent a report in a form Argus does not know")
        facts = {"Pithus report": f"https://beta.pithus.org/report/{target.sha256}"}
        findings = []
        if report.get("malware_bazaar"):
            findings.append(Finding("pithus-malware-bazaar", "MalwareBazaar lists this file", "high",
                                    evidence=str(report["malware_bazaar"])[:300]))
        vt = report.get("vt") if isinstance(report.get("vt"), dict) else {}
        if (bad := vt.get("malicious")) and isinstance(bad, int):
            findings.append(Finding("pithus-detections", "Pithus shows antivirus detections for this file",
                                    "high" if bad >= 3 else "medium", evidence=f"{bad} engines"))
        return self.result(findings=findings, facts=facts)


class Osv(Reputation):
    id = "osv"
    name = "OSV"
    license = "Apache-2.0"
    platforms = ("android",)
    url = "https://osv.dev"
    summary = "Known vulnerabilities in the libraries the app declares; sends their names, not the file"
    timeout = 60
    base = "https://api.osv.dev"

    def service(self, config: RunConfig, timeout: float) -> Service:
        return Service(self.name, self.base, {}, timeout)

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        path = config.artifacts.get("libraries")
        if not path or not Path(path).exists():
            raise PhaseSkipped("the app does not declare any library versions")
        libraries = [line.rsplit(" ", 1) for line in Path(path).read_text(encoding="utf-8").splitlines()]
        reply = self.service(config, timeout).call("POST", "/v1/querybatch", body={"queries": [
            {"package": {"name": name, "ecosystem": "Maven"}, "version": version} for name, version in libraries]})
        findings = []
        for (name, version), result in zip(libraries, reply.get("results") or [], strict=False):
            if ids := [v["id"] for v in (result or {}).get("vulns") or []]:
                findings.append(Finding("osv-vulnerable-library", f"Library with known vulnerabilities: {name}", "medium",
                                        evidence=f"{name} {version}: {', '.join(ids)}", masvs="MASVS-CODE-3", cwe="CWE-1395",
                                        recommendation="Update the library. Details are at osv.dev."))
        return self.result(findings=findings, facts={"Libraries checked": str(len(libraries))})


NETWORK = (VirusTotal, Koodous, Pithus, Osv)
