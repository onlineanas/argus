"""MobSF and the reputation services against a local stand-in server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from argus_mobile import archive, http, mobsf_server
from argus_mobile.manager import PhaseManager
from argus_mobile.model import RunConfig, Status, ToolError
from argus_mobile.tools import network
from argus_mobile.tools.mobsf import Mobsf

KEY = "k3y-that-must-not-leak"


@pytest.fixture
def server():
    """Answers from ``routes`` ("METHOD /path" to (code, body) or a callable) and records what it was sent."""

    class Handler(BaseHTTPRequestHandler):
        def handle_any(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            httpd.seen.append((f"{self.command} {self.path}", dict(self.headers), body))
            code, reply = httpd.routes.get(f"{self.command} {self.path}", (404, {}))
            if callable(reply):
                reply = reply()
            data = reply if isinstance(reply, bytes) else json.dumps(reply).encode()
            self.send_response(code)
            if code == 302:
                self.send_header("Location", "http://127.0.0.1:1/stolen")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = handle_any

        def log_message(self, *_):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.routes, httpd.seen, httpd.url = {}, [], f"http://127.0.0.1:{httpd.server_port}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def run(server, tmp_path, monkeypatch):
    for cls in network.NETWORK:
        monkeypatch.setattr(cls, "base", server.url)
        if hasattr(cls, "pause"):
            monkeypatch.setattr(cls, "pause", 0.01)

    def go(cls, target, **config):
        config = {"offline": False, "api_keys": {cls.api_key: KEY} if cls.api_key else {}, "mobsf_url": server.url} | config
        cfg = RunConfig(run_dir=tmp_path / "run", authorized=True, **config)
        cfg.run_dir.mkdir(exist_ok=True)
        cfg.artifacts.update(config.get("artifacts") or {})
        return PhaseManager([cls()], archive.inspect(target), cfg).run()[0]

    return go


@pytest.mark.parametrize("cls", network.NETWORK)
def test_nothing_is_sent_without_consent(server, run, apk, cls):
    assert run(cls, apk, offline=True).code == "SKIPPED_OFFLINE"
    assert run(cls, apk, offline=True, only={cls.id}, enabled={cls.id}).code == "SKIPPED_OFFLINE"
    if cls.api_key:
        assert run(cls, apk, api_keys={}).code == "SKIPPED_NO_API_KEY"
    assert server.seen == []


@pytest.mark.parametrize("cls", [c for c in network.NETWORK if c.api_key])
def test_unknown_file_is_not_uploaded_without_permission(server, run, apk, cls):
    result = run(cls, apk)
    assert result.status is Status.SKIPPED and "never seen" in result.reason
    assert [request.split()[0] for request, _, _ in server.seen] == ["GET"]


@pytest.mark.parametrize(("code", "text"), [(401, "rejected the API key"), (429, "quota"), (500, "HTTP 500"), (302, "redirect")])
@pytest.mark.parametrize("cls", [c for c in network.NETWORK if c.api_key])
def test_service_errors_are_explained_and_never_show_the_key(server, run, apk, cls, code, text):
    sha = archive.inspect(apk).sha256
    for path in (f"/files/{sha}", f"/apks/{sha}/", f"/report/{sha}"):
        server.routes[f"GET {path}"] = (code, {"error": KEY})
    result = run(cls, apk)
    assert result.status is Status.FAILED and text in result.reason and KEY not in result.reason


def test_unreachable_and_malformed(server, run, apk, monkeypatch):
    sha = archive.inspect(apk).sha256
    server.routes[f"GET /files/{sha}"] = (200, b"<html>")
    assert "not JSON" in run(network.VirusTotal, apk).reason
    monkeypatch.setattr(network.VirusTotal, "base", "http://127.0.0.1:1")
    assert "cannot be reached" in run(network.VirusTotal, apk).reason


def test_virustotal_known_file(server, run, apk):
    sha = archive.inspect(apk).sha256
    server.routes[f"GET /files/{sha}"] = (200, {"data": {"attributes": {
        "last_analysis_stats": {"malicious": 4, "suspicious": 0, "undetected": 60, "harmless": 0},
        "last_analysis_results": {"A": {"category": "malicious", "result": "Trojan.X"}, "B": {"category": "undetected"}}}}})
    result = run(network.VirusTotal, apk)
    assert result.findings[0].severity == "high" and "4 of 64 engines. A: Trojan.X" == result.findings[0].evidence
    assert server.seen[0][1]["X-Apikey"] == KEY


def test_virustotal_upload_and_poll(server, run, apk):
    states = iter(["queued", "completed"])
    server.routes["POST /files"] = (200, {"data": {"id": "a1"}})
    server.routes["GET /analyses/a1"] = (200, lambda: {"data": {"attributes": {"status": next(states), "stats": {"undetected": 3}}}})
    result = run(network.VirusTotal, apk, allow_upload=True)
    assert result.status is Status.SUCCESS and not result.findings
    body = next(b for r, _, b in server.seen if r == "POST /files")
    assert apk.read_bytes() in body and apk.name.encode() not in body


def test_upload_that_never_finishes_times_out(server, run, apk):
    server.routes["POST /files"] = (200, {"data": {"id": "a1"}})
    server.routes["GET /analyses/a1"] = (200, {"data": {"attributes": {"status": "queued"}}})
    assert run(network.VirusTotal, apk, allow_upload=True, timeout=1).status is Status.TIMEOUT


def test_koodous_and_pithus(server, run, apk):
    sha = archive.inspect(apk).sha256
    server.routes[f"GET /apks/{sha}/"] = (200, {"is_detected": True, "rating": -4, "tags": ["sms"]})
    assert "tags: sms" in run(network.Koodous, apk).findings[0].evidence
    server.routes[f"GET /report/{sha}"] = (200, {"message": "OK", "report": {"vt": {"malicious": 1}, "malware_bazaar": None}})
    assert run(network.Pithus, apk).findings[0].severity == "medium"
    assert server.seen[-1][1]["Authorization"] == f"Token {KEY}"


def test_osv(server, run, apk, tmp_path):
    assert "does not declare" in run(network.Osv, apk).reason
    path = tmp_path / "libraries.txt"
    path.write_text("a:b 1.0\nc:d 2.0")
    server.routes["POST /v1/querybatch"] = (200, {"results": [{"vulns": [{"id": "GHSA-1"}]}, {}]})
    result = run(network.Osv, apk, artifacts={"libraries": str(path)})
    assert [f.evidence for f in result.findings] == ["a:b 1.0: GHSA-1"]


SCORE = {
    "security_score": 40,
    "high": [{"title": "Activity (com.a.B) is not Protected. [android:exported=true]", "description": "x", "section": "manifest"},
             {"title": "Activity (com.a.C) is not Protected. [android:exported=true]", "description": "x", "section": "manifest"},
             {"title": "Uses ECB", "description": "Uses ECB", "section": "code"}],
    "warning": [{"title": "Library hash", "description": "Library hash", "section": "code"}],
}
REPORT = {"version": "v4.7.2", "secrets": ["hunter2hunter2hunter2"], "code_analysis": {"findings": {
    "ecb": {"files": {"com/a/X.java": "4"}, "metadata": {"description": "Uses ECB", "masvs": "MSTG-CRYPTO-2", "cwe": "CWE-327: x"}},
    "hash": {"files": {"com/google/X.java": "4"}, "metadata": {"description": "Library hash"}}}}}


def test_mobsf(server, run, apk):
    server.routes |= {"GET /api/v1/scans": (200, {}), "POST /api/v1/upload": (200, {"hash": "h1"}), "POST /api/v1/scan": (200, {}),
                      "POST /api/v1/report_json": (200, REPORT), "POST /api/v1/scorecard": (200, SCORE)}
    result = run(Mobsf, apk, offline=True)
    assert result.status is Status.SUCCESS, result.reason
    by_id = {f.id: f for f in result.findings}
    assert by_id["mobsf-activity-is-not-protected"].location == "com.a.B, com.a.C"
    assert (by_id["mobsf-ecb"].severity, by_id["mobsf-ecb"].cwe, by_id["mobsf-ecb"].location) == ("high", "CWE-327", "com/a/X.java")
    assert by_id["mobsf-hash"].severity == "info"
    assert "hunter2" not in by_id["mobsf-secret"].evidence
    assert result.version == "4.7.2" and result.facts["MobSF security score"] == "40 of 100"
    assert all(h["X-Mobsf-Api-Key"] == KEY for _, h, _ in server.seen)


def test_mobsf_that_is_down_or_remote(run, apk):
    result = run(Mobsf, apk, mobsf_url="http://127.0.0.1:1", offline=True)
    assert result.code == "SKIPPED_TOOL_MISSING" and "argus mobsf start" in result.reason
    assert run(Mobsf, apk, mobsf_url="http://mobsf.example:8000", offline=True).code == "SKIPPED_OFFLINE"


def test_only_loopback_counts_as_local():
    assert all(map(http.is_local, ("http://127.0.0.1:8000", "http://localhost", "http://[::1]:80")))
    assert not any(map(http.is_local, ("http://127.0.0.1.evil.example", "http://10.0.0.1", "http://localhost.evil.example", "")))


def test_file_addresses_are_refused():
    with pytest.raises(ToolError, match="not an http"):
        http.Service("x", "file:///etc/passwd", {}, 5).call("GET", "")


def test_mobsf_start_keeps_the_key_off_the_command_line(monkeypatch, server):
    calls = []

    def docker(*args, env=None, **_):
        calls.append((args, env))
        return ""

    server.routes["GET /api/v1/scans"] = (200, {})
    monkeypatch.setattr(mobsf_server, "_docker", docker)
    mobsf_server.start(port=int(server.url.rsplit(":", 1)[1]))
    args, env = next(c for c in calls if c[0][0] == "run")
    key = env["MOBSF_API_KEY"]
    assert len(key) == 64 and not any(key in a for a in args)
    assert any(a.startswith("127.0.0.1:") for a in args) and "--dns" in args
    assert mobsf_server.settings.load()["api_keys"]["mobsf"] == key
    assert mobsf_server.settings.config_path().stat().st_mode & 0o077 == 0
