"""The web version: its API over real HTTP semantics, its safety rules and its start-up."""

import io
import json
import os
import plistlib
import struct
import subprocess
import sys
import time
import zipfile
import zlib
from pathlib import Path
from types import SimpleNamespace

import fixtures
import pytest

from argus_mobile import appinfo, archive, axml, resources, settings, updates
from argus_mobile.model import Finding, PhaseResult, RunConfig, Status
from argus_mobile.tools import registry
from argus_mobile.web import components, files, launch, mobsf_view, tls, worker
from argus_mobile.web.auth import Account
from argus_mobile.web.server import App, create, host_allowed
from argus_mobile.web.store import Store, clean_name

PASSWORD = "correct horse battery"
JS = {"X-Argus": "1"}


@pytest.fixture
def core(tmp_path, monkeypatch):
    monkeypatch.setattr(components, "mobsf", lambda: {"ready": False})
    app = App(tmp_path / "web", online=False)
    app.account.set_password(PASSWORD)
    yield app
    app.close()


@pytest.fixture
def visitor(core):
    return create(core).test_client()


@pytest.fixture
def client(core, visitor):
    assert visitor.post("/api/login", json={"password": PASSWORD}, headers=JS, base_url="https://localhost").status_code == 200
    return Client(visitor, core.store)


class Client:
    """A signed-in browser: right address, right header."""

    def __init__(self, raw, store):
        self.raw, self.store = raw, store

    def get(self, path):
        return self.raw.get(path, base_url="https://localhost")

    def post(self, path, **kwargs):
        return self.raw.post(path, headers=JS, base_url="https://localhost", **kwargs)

    def delete(self, path):
        return self.raw.delete(path, headers=JS, base_url="https://localhost")

    def upload(self, path: Path, name="app.apk"):
        return self.post(f"/api/scans?name={name}", data=path.read_bytes())

    def wait(self, scan_id, *statuses, seconds=40):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            data = self.get(f"/api/scans/{scan_id}").json
            if data["status"] in statuses:
                return data
            time.sleep(0.1)
        raise AssertionError(f"still {data['status']}")


# -- scanning -----------------------------------------------------------------------------------------


def test_upload_shows_hashes_and_details_before_any_scan(client, apk):
    reply = client.upload(apk, "../../My App.apk")
    assert reply.status_code == 201
    data = client.get(f"/api/scans/{reply.json['id']}").json
    info = data["info"]
    assert data["status"] == "ready" and data["filename"] == "My App.apk"
    assert (len(info["md5"]), len(info["sha1"]), len(info["sha256"])) == (32, 40, 64)
    assert info["app_id"] == "com.example.vuln" and info["min_os"] == "19 (Android 4.4)"
    assert info["main"] == "com.example.vuln.Main"
    exported = {c["name"]: c["exported"] for c in info["components"]["activity"]}
    assert exported["com.example.vuln.Admin"] is True


def test_a_scan_from_start_to_report(client, tmp_path):
    apk = fixtures.make_apk(tmp_path / "keys.apk", strings=["x", fixtures.AWS])
    scan = client.upload(apk).json["id"]
    phases = client.get(f"/api/scans/{scan}/plan").json["phases"]
    assert next(p for p in phases if p["id"] == "ghidra")["chosen"] is False
    assert client.post(f"/api/scans/{scan}/start", json={"authorized": True, "phases": ["misconfig", "secrets"]}).status_code == 200
    data = client.wait(scan, "done", "failed")
    assert data["status"] == "done", data["error"]
    assert data["summary"]["critical"] >= 1
    results = client.get(f"/api/scans/{scan}/results").json
    assert results["complete"] and any(f["id"] == "CHECK_DEBUGGABLE" for f in results["findings"])
    assert [p["id"] for p in results["progress"]["order"]] == ["misconfig", "secrets"]
    found = {(i["category"], i["provider"]) for i in results["extracted"]}
    assert ("api-key", "Amazon Web Services") in found and results["categories"]
    for kind in ("html", "md", "json", "sarif"):
        reply = client.get(f"/api/scans/{scan}/report.{kind}")
        assert reply.status_code == 200 and "attachment" in reply.headers["Content-Disposition"]
    page = client.get(f"/api/scans/{scan}/report.html?view")
    assert page.headers["Content-Security-Policy"].startswith("sandbox allow-scripts;")
    assert client.delete(f"/api/scans/{scan}").status_code == 200
    assert client.get(f"/api/scans/{scan}").status_code == 404


def test_results_during_a_scan_are_merged_like_the_report(client, apk):
    scan = client.store.get(client.upload(apk).json["id"])
    secret = dict(id="aws-access-key", title="AWS key", severity="high", ref="r1", category="api-key")
    item = {"category": "api-key", "value": "AKIA…[redacted]", "provider": "Amazon Web Services", "service": "IAM access key ID",
            "severity": "high", "interesting": True, "secret": True, "ref": "r1"}
    phases = [PhaseResult(i, i, Status.SUCCESS, findings=[Finding(tool=i, **secret)], extracted=[{**item, "tools": [i]}],
                          attempts=["normal: crashed", "less memory: worked"]).to_dict() for i in ("secrets", "trufflehog")]
    scan.run_dir.mkdir()
    (scan.run_dir / "state.json").write_text(json.dumps({"phases": phases}))
    (scan.run_dir / "progress.json").write_text('{"running": {"step": "trying again without resources"}}')
    shown = client.get(f"/api/scans/{scan.id}/results").json
    assert [f["tools"] for f in shown["findings"]] == [["secrets", "trufflehog"]] and shown["summary"]["high"] == 1
    assert shown["categories"] == [{"id": "api-key", "name": "API keys", "count": 1}]
    assert shown["extracted"][0]["tools"] == ["secrets", "trufflehog"]
    assert shown["progress"]["step"] == "trying again without resources" and len(shown["phases"][0]["attempts"]) == 2
    assert not shown["complete"] and "extracted" not in shown["phases"][0]


def test_other_configuration_files_are_shown(client, ipa):
    scan = client.upload(ipa, "app.ipa").json["id"]
    assert client.get(f"/api/scans/{scan}/manifest").json["others"] == []
    client.post(f"/api/scans/{scan}/start", json={"authorized": True, "phases": ["misconfig"]})
    client.wait(scan, "done")
    names = [f["name"] for f in client.get(f"/api/scans/{scan}/manifest").json["others"]]
    assert "Info.plist" not in names and names == [n for n in names if (client.store.get(scan).run_dir / "app" / n).is_file()]


def test_ipa_upload(client, ipa):
    scan = client.upload(ipa, "app.ipa").json
    assert scan["platform"] == "ios"
    shown = client.get(f"/api/scans/{scan['id']}/manifest").json
    assert shown["name"] == "Info.plist" and "<key>NSAllowsArbitraryLoads</key>" in shown["text"]


@pytest.mark.parametrize("body, message", [
    ({"phases": ["misconfig"]}, "authorized"),
    ({"authorized": "yes", "phases": ["misconfig"]}, "authorized"),
    ({"authorized": True, "phases": ["nonsense"]}, "phases"),
    ({"authorized": True, "phases": []}, "at least one"),
    ({"authorized": True, "phases": ["misconfig"], "timeout": -5}, "time limit"),
])
def test_a_scan_that_may_not_start(client, core, apk, body, message):
    scan = client.upload(apk).json["id"]
    reply = client.post(f"/api/scans/{scan}/start", json=body)
    assert reply.status_code == 400 and message in reply.json["error"]
    assert core.store.get(scan).status == "ready"


def test_stop_and_resume(client, core, apk, fake):
    fake("jadx", "import time\nif '--version' in args: print('1.5.1'); sys.exit()\ntime.sleep(60)")
    scan = client.upload(apk).json["id"]
    client.post(f"/api/scans/{scan}/start", json={"authorized": True, "phases": ["misconfig", "jadx"]})
    end = time.monotonic() + 30
    while client.get(f"/api/scans/{scan}/results").json["progress"].get("phase") != "jadx":
        assert time.monotonic() < end
        time.sleep(0.1)
    assert client.delete(f"/api/scans/{scan}").status_code == 409
    client.post(f"/api/scans/{scan}/stop", json={})
    assert client.wait(scan, "interrupted")["summary"]["critical"] == 1
    fake("jadx", "sys.exit(3)")
    assert client.post(f"/api/scans/{scan}/resume", json={}).status_code == 200
    client.wait(scan, "done")
    phases = {p["id"]: p["status"] for p in client.get(f"/api/scans/{scan}/results").json["phases"]}
    assert phases["misconfig"] == "SUCCESS" and phases["jadx"] == "FAILED"


def test_network_and_uploads_stay_off_unless_asked():
    config = worker.config_for({"authorized": True}, {}, Path("."))
    assert config.offline and not config.allow_upload and not config.dynamic and config.redact
    assert worker.config_for({}, {}, Path(".")).authorized is False
    assert worker.config_for({"authorized": "true"}, {}, Path(".")).authorized is False


def test_live_view_leaves_out_what_cannot_run():
    config = RunConfig(offline=True, disabled={"secrets"})
    shown = {t.id for t in registry() if worker.might_run(t, config)}
    assert "misconfig" in shown and not shown & {"secrets", "virustotal", "osv", "frida", "ghidra"}


def test_server_restart_keeps_scans(tmp_path, apk):
    store = Store(tmp_path / "w")
    folder = store.new_folder()
    (folder / "upload").write_bytes(apk.read_bytes())
    scan = store.add(folder, "a.apk")
    scan.update(status="running", options={"authorized": True})
    half = store.new_folder()
    app = App(tmp_path / "w", online=False)
    try:
        again = app.store.get(scan.id)
        assert again.status == "interrupted" and "Resume" in again.meta["error"]
        assert not half.exists()
    finally:
        app.close()


# -- bad files ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("content, message", [
    (b"hello", "not a valid archive"), (b"", "empty"), (b"PK\x03\x04" + b"\0" * 80, "not a valid archive"),
])
def test_files_that_are_not_apps(client, core, content, message):
    reply = client.post("/api/scans?name=x.apk", data=content)
    assert reply.status_code == 400 and message in reply.json["error"]
    assert str(core.store.home) not in reply.json["error"]
    assert not list(core.store.scans_dir.iterdir())


def test_too_large(client, core, apk):
    core.max_upload = 10
    assert client.upload(apk).status_code == 413


def test_full_disk(client, apk, monkeypatch):
    monkeypatch.setattr("argus_mobile.web.server.shutil.disk_usage", lambda _p: SimpleNamespace(free=5))
    reply = client.upload(apk)
    assert reply.status_code == 507 and "disk space" in reply.json["error"]


def test_details_that_cannot_be_read_do_not_stop_the_upload(client, apk, monkeypatch):
    monkeypatch.setattr(appinfo, "describe", lambda _t: (_ for _ in ()).throw(ValueError("odd")))
    data = client.get(f"/api/scans/{client.upload(apk).json['id']}").json
    assert "odd" in data["info"]["notice"] and data["info"]["sha1"]


def test_display_names():
    assert clean_name("C:\\x\\a\u202egpj.apk") == "agpj.apk" and clean_name("") == "app"


# -- who may do what ----------------------------------------------------------------------------------


def test_nothing_without_signing_in(visitor):
    for path in ("/api/scans", "/api/settings", "/api/components", "/api/scans/x/report.html", "/api/mobsf"):
        assert visitor.get(path, base_url="https://localhost").status_code == 401
    assert visitor.post("/api/scans?name=a", data=b"x", headers=JS, base_url="https://localhost").status_code == 401


def test_every_other_route_needs_a_session(core):
    """A route added later cannot be forgotten."""
    app = create(core)
    for rule in app.url_map.iter_rules():
        if rule.endpoint in ("index", "static_file", "one_time_link", "who", "login"):
            continue
        path = "/" + "/".join("html" if p.startswith("<any") else "x" if "<" in p else p for p in rule.rule.strip("/").split("/"))
        method = "POST" if "POST" in rule.methods else "DELETE" if "DELETE" in rule.methods else "GET"
        reply = app.test_client().open(path, method=method, headers=JS, base_url="https://localhost")
        assert reply.status_code == 401, rule


def test_requests_from_other_sites_are_refused(client):
    assert client.raw.post("/api/logout", base_url="https://localhost").status_code == 403


@pytest.mark.parametrize("host, good", [
    ("localhost:8765", True), ("127.0.0.1:8765", True), ("192.168.1.5", True), ("[::1]:8765", True), ("[fe80::1]", True),
    ("evil.example", False), ("localhost.evil.example:8765", False), ("argus.lan:8765", True), ("", False),
])
def test_host_names(host, good):
    assert host_allowed(host, {"argus.lan"}) is good


def test_dns_rebinding_gets_nothing(visitor):
    assert visitor.get("/", base_url="https://evil.example").status_code == 421


def test_cookie_is_locked_down(visitor):
    cookie = visitor.post("/api/login", json={"password": PASSWORD}, headers=JS, base_url="https://localhost").headers["Set-Cookie"]
    assert all(part in cookie for part in ("Secure", "HttpOnly", "SameSite=Strict"))


def test_guessing_is_slowed_down(visitor):
    codes = [visitor.post("/api/login", json={"password": "wrong"}, headers=JS, base_url="https://localhost").status_code for _ in range(10)]
    assert codes[0] == 403 and codes[-1] == 429
    assert visitor.post("/api/login", json={"password": PASSWORD}, headers=JS, base_url="https://localhost").status_code == 429


def test_sign_in_link_works_once(core):
    app, token = create(core), core.account.new_token()
    first, second = app.test_client(), app.test_client()
    for browser, signed_in in ((first, True), (second, False)):
        browser.get(f"/signin/{token}", base_url="https://localhost")
        assert browser.get("/api/session", base_url="https://localhost").json["signed_in"] is signed_in


def test_new_password_signs_everyone_else_out(core):
    app = create(core)
    mine, other = app.test_client(), app.test_client()
    for browser in (mine, other):
        browser.post("/api/login", json={"password": PASSWORD}, headers=JS, base_url="https://localhost")
    short = mine.post("/api/password", json={"current": PASSWORD, "new": "short"}, headers=JS, base_url="https://localhost")
    assert short.status_code == 400
    assert mine.post("/api/password", json={"current": PASSWORD, "new": "another long one"}, headers=JS, base_url="https://localhost").status_code == 200
    assert mine.get("/api/scans", base_url="https://localhost").status_code == 200
    assert other.get("/api/scans", base_url="https://localhost").status_code == 401


def test_account_file_is_private(tmp_path):
    account = Account(tmp_path / "account.yaml")
    assert account.first_password and account.first_password not in account.path.read_text()
    assert account.path.stat().st_mode & 0o777 == 0o600


def test_pages_run_no_foreign_code(visitor):
    page = visitor.get("/", base_url="https://localhost")
    assert "script-src 'self'" in page.headers["Content-Security-Policy"] and b"style=" not in page.data and b"onclick" not in page.data
    script = (Path(files.__file__).parent / "static" / "app.js").read_text()
    assert "innerHTML" not in script and "insertAdjacentHTML" not in script and "eval(" not in script


# -- settings and tools -------------------------------------------------------------------------------


def test_keys_are_saved_but_never_shown(client):
    assert client.post("/api/settings", json={"keys": {"virustotal": "abc123"}, "mobsf_url": "http://10.0.0.5:8000/", "updates": "never"}).status_code == 200
    assert settings.load()["api_keys"] == {"virustotal": "abc123"} and settings.load()["mobsf_url"] == "http://10.0.0.5:8000"
    shown = client.get("/api/settings")
    assert b"abc123" not in shown.data and next(k for k in shown.json["keys"] if k["id"] == "virustotal")["set"]
    client.post("/api/settings", json={"keys": {"virustotal": ""}})
    assert "api_keys" not in settings.load()


@pytest.mark.parametrize("change", [{"mobsf_url": "file:///etc/passwd"}, {"keys": {"other": "x"}}, {"keys": {"mobsf": "a\nb"}},
                                    {"min_sdk": "x"}, {"updates": "sometimes"}])
def test_bad_settings_are_refused(client, change):
    assert client.post("/api/settings", json=change).status_code == 400
    assert settings.load() == {}


def test_damaged_settings_file_is_explained(client):
    settings.config_path().write_text("a: [")
    reply = client.get("/api/settings")
    assert reply.status_code == 500 and "settings file" in reply.json["error"]


def test_tools_page_shows_update_status(client, monkeypatch):
    found = updates.Status("2026-01-01T00:00:00+00:00", [
        updates.Component("argus", "Argus", "1.0", "1.1", True, "argus install --update argus"),
        updates.Component("jadx", "JADX", "1.5.0", "1.5.1", True, "argus install --update jadx"),
        updates.Component("mobsf", "MobSF", "4.0", "4.0", False, "argus install --update mobsf")])
    monkeypatch.setattr(updates, "status", lambda refresh=False: found)
    rows = {c["id"]: c for c in client.get("/api/components").json["components"]}
    assert rows["argus"]["outdated"] and rows["jadx"]["latest"] == "1.5.1" and rows["jadx"]["recipe"] == "jadx"
    assert rows["mobsf"]["present"] and rows["mobsf"]["outdated"] is False


def test_install_runs_only_known_tools(client, core, monkeypatch):
    asked = []
    monkeypatch.setattr(core.commands, "start", lambda title, target, argv, after: asked.append(argv) or True)
    assert client.post("/api/components/jadx/install", json={}).status_code == 200
    assert client.post("/api/components/--help/install", json={}).status_code == 404
    assert client.post("/api/mobsf/start", json={}).status_code == 200
    assert asked == [["install", "--update", "jadx"], ["mobsf", "start"]]


def test_command_output_is_shown(core):
    assert core.commands.start("Phases", "", ["phases"], lambda: None)
    end = time.monotonic() + 30
    while core.commands.status()["running"] and time.monotonic() < end:
        time.sleep(0.1)
    assert core.commands.status()["ok"] and "misconfig" in core.commands.status()["output"]


def test_mobsf_summary_survives_odd_reports():
    assert mobsf_view.summary({})["urls"] == []
    out = mobsf_view.summary({"appsec": {"security_score": 41}, "urls": [{"urls": ["http://a.b", "Data:block:"], "path": "x.java"}, None], "trackers": {"trackers": [{"name": "T"}]},
                         "domains": {"a.b": {"bad": "yes", "geolocation": None}}, "permissions": {"P": {"status": "normal"}}})
    assert out["score"] == 41 and out["urls"] == [{"value": "http://a.b", "path": "x.java"}] and out["domains"][0]["bad"]


MOBSF = {
    "package_name": "com.example.app", "appsec": {"security_score": 40, "high": [{"title": "Debuggable"}], "secure": [{"title": "Pinned"}]},
    "certificate_analysis": {"certificate_findings": [["high", "Signed with a debug key", "Debug certificate"], ["bad"]], "certificate_info": "CN=Debug"},
    "manifest_analysis": {"manifest_findings": [{"severity": "info", "title": "B"}, {"severity": "high", "title": "A", "description": "why"}]},
    "code_analysis": {"findings": {"log": {"files": {"a/Main.java": "3,4", "../../meta.json": "1"}, "metadata": {"severity": "warning", "description": "Logs", "cwe": "CWE-532"}}}},
    "secrets": ['"db_password" : "hunter2hunter2"', '"title_password" : "Password:"'],
    "urls": [{"urls": ["https://bob:swordfish99@a.example/x", "https://a.example/hunter2hunter2"], "path": "a/Main.java"}],
    "logs": [{"status": "Decompiling", "exception": "JADX died"}, {"status": "Failed to get app details", "exception": "offline"}],
}


def test_mobsf_report_is_arranged_and_hides_secrets():
    out = mobsf_view.summary(MOBSF)
    parts = {s["id"]: s["rows"] for s in out["sections"]}
    assert [r["title"] for r in parts["manifest"]] == ["A", "B"] and parts["certificate"][0]["text"] == "Signed with a debug key"
    assert parts["code"][0]["refs"] == "CWE-532" and out["counts"]["high"] == 1 and out["passed"] == ["Pinned"]
    assert len(out["notes"]) == 1 and "JADX died" in out["notes"][0]  # failed lookups are normal without internet
    assert "hunter2hunter2" not in json.dumps(out) and "swordfish99" not in json.dumps(out)
    assert any(s.startswith("db_password: ") for s in out["secrets"])
    assert "hunter2hunter2" in json.dumps(mobsf_view.summary(MOBSF, show_secrets=True))


def test_mobsf_says_when_it_left_out_the_apps_own_code():
    assert "did not read" in mobsf_view.summary({"package_name": "com.android.bank"})["notes"][0]
    assert mobsf_view.summary({"package_name": "com.example.bank"})["notes"] == []


@pytest.mark.parametrize("key", list(MOBSF) + ["binary_analysis", "macho_analysis", "dylib_analysis", "apkid", "file_analysis", "network_security",
                                               "android_api", "behaviour", "permission_mapping", "firebase_urls", "sbom", "trackers", "domains"])
@pytest.mark.parametrize("value", [None, [], {}, "x", 3, [None, 1, "x", [], {}], {"x": None}, {"x": [1]}, {"findings": {"x": {"metadata": 1}}}])
def test_mobsf_odd_shapes(key, value):
    json.dumps(mobsf_view.summary({**MOBSF, key: value}))


def test_mobsf_tab_links_to_decompiled_files_only(client, apk):
    scan_id = client.upload(apk).json["id"]
    folder = client.store.get(scan_id).run_dir / "artifacts"
    for name, content in (("mobsf/report.json", json.dumps(MOBSF)), ("jadx/out/sources/a/Main.java", "class Main {}")):
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(content)
    view = client.get(f"/api/scans/{scan_id}/mobsf").json
    places = next(s for s in view["sections"] if s["id"] == "code")["rows"][0]["places"]
    assert places == [{"path": "a/Main.java", "lines": "3,4", "file": "jadx/out/sources/a/Main.java"}, {"path": "../../meta.json", "lines": "1"}]
    assert client.get(f"/api/scans/{scan_id}/files?read&path={places[0]['file']}").json["text"] == "class Main {}"


# -- files --------------------------------------------------------------------------------------------


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "artifacts"
    (root / "jadx/a").mkdir(parents=True)
    (root / "jadx/a/Main.java").write_text("class Main {\n  String key = \"Secret\";\n}\n")
    (root / "jadx/lib.so").write_bytes(b"\x7fELF\0\0")
    (root / "jadx/M.xml").write_bytes(fixtures.axml(fixtures.CLEAN))
    (root / "jadx/I.plist").write_bytes(plistlib.dumps({"a": 1}, fmt=plistlib.FMT_BINARY))
    (tmp_path / "outside.txt").write_text("Secret outside")
    (root / "jadx/link").symlink_to(tmp_path / "outside.txt")
    (root / "jadx/up").symlink_to(tmp_path)
    return root


def test_file_viewer(tree):
    names = [e["name"] for e in files.listing(tree, "jadx")["entries"]]
    assert names == ["a", "I.plist", "lib.so", "M.xml"]
    assert "class Main" in files.text(tree, "jadx/a/Main.java")["text"]
    assert 'package="com.example.clean"' in files.text(tree, "jadx/M.xml")["text"]
    assert "<integer>1</integer>" in files.text(tree, "jadx/I.plist")["text"]
    with pytest.raises(files.NotShown):
        files.text(tree, "jadx/lib.so")


@pytest.mark.parametrize("path", ["../outside.txt", "/etc/passwd", "jadx/link", "jadx/up/outside.txt", "jadx/../../outside.txt", "nope", "a\0b"])
def test_file_viewer_cannot_leave_the_scan(tree, path):
    with pytest.raises(FileNotFoundError):
        files.text(tree, path)


def test_file_search(tree):
    hits = files.search(tree, "secret")["hits"]
    assert hits == [{"path": "jadx/a/Main.java", "line": 2, "text": 'String key = "Secret";'}]
    assert files.search(tree, "lib.s")["hits"][0]["path"] == "jadx/lib.so"


def test_java_is_listed_before_smali(tmp_path):
    for name in ("apktool/A.smali", "jadx/A.java"):
        path = tmp_path / name
        path.parent.mkdir()
        path.write_text("needle")
    assert [h["path"] for h in files.search(tmp_path, "needle")["hits"]] == ["jadx/A.java", "apktool/A.smali"]


def test_manifest_is_readable_xml(client, apk):
    shown = client.get(f"/api/scans/{client.upload(apk).json['id']}/manifest").json
    root = axml.ET.fromstring(shown["text"].encode())
    assert root.find("application").get(axml.ANDROID + "debuggable") == "true"


def test_manifest_text_is_escaped():
    text = files.pretty(axml.ET.fromstring('<a b="&quot;&lt;x"><c>&lt;script></c></a>'))
    assert axml.ET.fromstring(text.encode())[0].text == "<script>"


# -- names and icons ----------------------------------------------------------------------------------


def table(entries):
    """A resource table: package 0x7f, one type, entries of (kind, value) or None."""
    pool_strings = ["My App", "res/icon.png"]
    data, offsets = b"", []
    for text in pool_strings:
        offsets.append(len(data))
        data += struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\0\0"
    data += b"\0" * (-len(data) % 4)
    start = 28 + 8
    pool = struct.pack("<HHIIIIII2I", 1, 28, start + len(data), 2, 0, 0, start, 0, *offsets) + data
    body, places = b"", []
    for entry in entries:
        places.append(0xFFFFFFFF if entry is None else len(body))
        body += b"" if entry is None else struct.pack("<HHIHBBI", 8, 0, 0, 8, 0, *entry)
    header = 20 + 28
    size = header + 4 * len(entries) + len(body)
    kind = struct.pack("<HHIBBHII", 0x0201, header, size, 1, 0, 0, len(entries), header + 4 * len(entries))
    kind += struct.pack("<I", 28).ljust(28, b"\0") + struct.pack(f"<{len(places)}I", *places) + body
    package = struct.pack("<HHII", 0x0200, 288, 288 + len(kind), 0x7F).ljust(288, b"\0") + kind
    return struct.pack("<HHII", 2, 12, 12 + len(pool) + len(package), 1) + pool + package


def test_resource_lookup():
    found = resources.Resources(table([(3, 0), (1, 0x7F010000), None, (1, 0x7F010003), (3, 99)]))
    assert found.text(0x7F010000) == "My App" and found.text(0x7F010001) == "My App"
    assert found.text(0x7F010002) == "" and found.text(0x7F010003) == "" and found.text(0x7F010004) == ""


@pytest.mark.parametrize("cut", [0, 5, 40, 200, 380, 420])
def test_damaged_resource_table(cut):
    try:
        resources.Resources(table([(3, 0)])[:cut]).text(0x7F010000)
    except axml.AxmlError:
        pass


def test_xcode_png_becomes_a_normal_one():
    def part(kind, content):
        return struct.pack(">I", len(content)) + kind + content + b"\0\0\0\0"

    packer = zlib.compressobj(wbits=-15)
    pixels = packer.compress(b"\0" + bytes([1, 2, 3, 255])) + packer.flush()  # blue 1, green 2, red 3
    odd = b"\x89PNG\r\n\x1a\n" + part(b"CgBI", b"\0" * 4) + part(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)) + part(b"IDAT", pixels)
    fixed = resources.standard_png(odd)
    assert b"CgBI" not in fixed and appinfo.image_type(fixed) == "image/png"
    start = fixed.index(b"IDAT")
    size = struct.unpack(">I", fixed[start - 4 : start])[0]
    assert zlib.decompress(fixed[start + 4 : start + 4 + size]) == b"\0" + bytes([3, 2, 1, 255])


def test_svg_is_never_an_icon():
    assert appinfo.image_type(b"<svg onload=alert(1)>") is None


def test_details_without_the_cryptography_package(apk, monkeypatch):
    monkeypatch.setitem(sys.modules, "cryptography", None)
    monkeypatch.setitem(sys.modules, "cryptography.x509", None)
    info, _icon = appinfo.describe(archive.inspect(apk))
    assert info["sha1"] and appinfo.certificate(b"junk")["sha256"]


# -- certificate and start-up -------------------------------------------------------------------------


def test_certificate_is_made_once_and_kept(tmp_path):
    first = tls.ensure(tmp_path, ["localhost", "127.0.0.1"])
    print_ = tls.fingerprint(first[0])
    assert first[1].stat().st_mode & 0o777 == 0o600 and len(print_) == 95
    tls.ensure(tmp_path, ["localhost"])
    assert tls.fingerprint(first[0]) == print_
    tls.ensure(tmp_path, ["localhost", "argus.lan"])
    assert tls.fingerprint(first[0]) != print_
    first[0].write_text("damaged")
    tls.ensure(tmp_path, ["localhost"])
    assert tls.fingerprint(first[0])


def args(*argv):
    import argparse

    return launch.options(argparse.ArgumentParser()).parse_args(argv)


def test_missing_packages_in_the_systems_python(monkeypatch):
    monkeypatch.setattr(launch, "broken", lambda: {"flask": "ModuleNotFoundError"})
    monkeypatch.setattr(sys, "prefix", sys.base_prefix)
    with pytest.raises(launch.StartError, match="belongs to the system"):
        launch.ensure_packages()


@pytest.mark.parametrize("pip_works", [True, False])
def test_missing_packages_are_fetched(monkeypatch, capsys, pip_works):
    calls = []

    def run(argv, **_kw):
        calls.append(argv)
        failed = "install" in argv and not pip_works
        return subprocess.CompletedProcess(argv, int(failed), "", "ERROR: No matching distribution found" if failed else "")

    monkeypatch.setattr(launch, "broken", lambda: {"flask": "ModuleNotFoundError"})
    monkeypatch.setattr(sys, "prefix", "/some/venv")
    monkeypatch.setattr(launch.subprocess, "run", run)
    monkeypatch.setattr(launch.os, "execv", lambda *a: calls.append("restart"))
    monkeypatch.setenv("ARGUS_WEB_RETRY", "")
    if pip_works:
        launch.ensure_packages()
        assert calls[-1] == "restart" and any("flask" in str(a) for a in calls[-2])
    else:
        with pytest.raises(launch.StartError, match="No matching distribution"):
            launch.ensure_packages()


def test_packages_that_still_do_not_load(monkeypatch):
    monkeypatch.setattr(launch, "broken", lambda: {"cryptography": "ImportError: wrong ELF class"})
    monkeypatch.setattr(sys, "prefix", "/some/venv")
    monkeypatch.setattr(launch.subprocess, "run", lambda argv, **_kw: subprocess.CompletedProcess(argv, 0, "", ""))
    monkeypatch.setenv("ARGUS_WEB_RETRY", "1")
    with pytest.raises(launch.StartError, match="wrong ELF class"):
        launch.ensure_packages()


def test_two_servers_cannot_share_a_folder(tmp_path):
    lock = launch.open_home(tmp_path / "w")
    with pytest.raises(launch.StartError, match="already running"):
        launch.open_home(tmp_path / "w")
    lock.close()


def test_unwritable_folder(tmp_path):
    (tmp_path / "file").write_text("")
    with pytest.raises(launch.StartError, match="ARGUS_WEB_HOME"):
        launch.open_home(tmp_path / "file" / "w")


def test_certificate_options(tmp_path):
    assert launch.certificate(args("--http"), tmp_path) is None
    with pytest.raises(launch.StartError, match="belong together"):
        launch.certificate(args("--cert", "a.pem"), tmp_path)
    with pytest.raises(launch.StartError, match="cannot be used"):
        launch.certificate(args("--cert", "a.pem", "--key", "b.pem"), tmp_path)


def test_server_over_https(tmp_path):
    """The real thing: start it, reach it with its own certificate, stop it."""
    import re
    import socket
    import ssl
    import urllib.request

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = {**os.environ, "ARGUS_WEB_HOME": str(tmp_path / "w"), "PYTHONUNBUFFERED": "1"}
    argv = [sys.executable, "-m", "argus_mobile", "web", "--no-update-check", "--port", str(port)]
    server = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        output = ""
        for line in server.stdout:
            output += line
            if "Ctrl+C" in line:
                break
        assert re.search(r"Your password is +\S{16}", output) and "SHA-256 fingerprint" in output and "/signin/" not in output
        context = ssl.create_default_context(cafile=str(tmp_path / "w" / "argus-web.crt"))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
        with opener.open(f"https://localhost:{port}/api/session") as reply:
            assert json.load(reply)["signed_in"] is False
        second = subprocess.run(argv, env={**env, "ARGUS_WEB_HOME": str(tmp_path / "other")}, capture_output=True, text=True, timeout=30)
        assert second.returncode == 1 and "--port" in second.stderr and "Traceback" not in second.stderr
    finally:
        server.terminate()
        assert server.wait(20) == 0


def test_raw_output_download(client, core, apk):
    scan = client.upload(apk).json["id"]
    folder = core.store.get(scan).run_dir / "artifacts" / "jadx"
    folder.mkdir(parents=True)
    (folder / "A.java").write_text("class A {}")
    (folder / "leak").symlink_to("/etc/passwd")
    with zipfile.ZipFile(io.BytesIO(client.get(f"/api/scans/{scan}/artifacts.zip").data)) as zf:
        assert zf.namelist() == ["jadx/A.java"]
