"""Sorting what an app gives away: categories, key identification, readable files and the tries behind them."""

import json
import shutil

import fixtures
import pytest

from argus_mobile import appfiles, archive, identify, owasp, redact, report, topics
from argus_mobile.checks import extract
from argus_mobile.checks.secrets import Secrets
from argus_mobile.manager import PhaseManager
from argus_mobile.model import Finding, PhaseResult, RunConfig, Status, ToolError, ToolTimeout
from argus_mobile.tools import static
from argus_mobile.tools.base import Tool

JAVA = '''package com.example.vuln;
public class Config {
    static final String MAPS_KEY = "%s";
    static final String API_KEY = "%s";
    String dbPassword = "S3cret!pass";
    String passwordHint = "Your1 birthday";
    static final String KEY_PASSWORD = "user_password";
    int adminPin = 4821;
    void check(String username, String pin) {
        if (username.equals("devadmin")) { go("https://staging.bank-app.com/v1/login"); }
        SecretKeySpec s; byte[] key = "0123456789abcdeZ".getBytes(); String aesKey = "k9Lm2Np4Rs6Tu8Vw";
        mail("jane.doe@bank-app.com"); call("tel:+49 30 1234567"); connect("192.168.4.20");
        pin("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    }
}
''' % (fixtures.GOOGLE, "AIza" + "SyB" + "1c2D3e4F5g6H7i8J9k0L1m2N3o4P5q6R")
LIBRARY = 'package com.google.x; class A { String password = "Hidden1!"; String u = "https://www.library-site.com/doc"; }'


@pytest.fixture
def scan(tmp_path, fake):
    """Scan an app whose decompiled source is JAVA."""
    def go(files=None, strings=("hello",), java=JAVA, **config):
        source = tmp_path / "java"
        for name, text in (("com/example/vuln/Config.java", java), ("com/google/x/A.java", LIBRARY)):
            (source / name).parent.mkdir(parents=True, exist_ok=True)
            (source / name).write_text(text)
        app = fixtures.make_apk(tmp_path / "app.apk", files=files, strings=strings)
        folder = tmp_path / "run"
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir()
        cfg = RunConfig(run_dir=folder, authorized=True, artifacts={"jadx_sources": str(source)}, **config)
        manager = PhaseManager([Secrets(), extract.Extract()], archive.inspect(app), cfg)
        results = manager.run()
        assert [r.status for r in results] == [Status.SUCCESS] * 2, results
        return cfg, results, report.extracted(results)

    return go


def by(items, category):
    return {i.value: i for i in items if i.category == category}


def test_values_are_sorted_by_what_they_are(scan):
    _cfg, results, items = scan(strings=("hello", fixtures.GOOGLE), redact=False)
    assert by(items, "password")["S3cret!pass"].name == "dbPassword"
    assert set(by(items, "password")) == {"S3cret!pass"}, "hints, setting names and library code are not passwords"
    assert by(items, "pin")["4821"].interesting
    assert "k9Lm2Np4Rs6Tu8Vw" in by(items, "crypto-key")
    assert by(items, "username")["devadmin"].interesting and by(items, "username")["devadmin"].confidence == "likely"
    assert "jane.doe@bank-app.com" in by(items, "email")
    assert "+49 30 1234567" in by(items, "phone")
    assert by(items, "ip")["192.168.4.20"].interesting
    assert by(items, "domain")["staging.bank-app.com"].interesting
    assert not by(items, "domain")["www.library-site.com"].interesting
    assert len(by(items, "certificate-pin")) == 1
    titles = {f.id for f in results[1].findings}
    assert {"CHECK_EXTRACT:password", "CHECK_EXTRACT:pin", "CHECK_EXTRACT:crypto-key", "CHECK_EXTRACT:special-user",
            "CHECK_EXTRACT:internal-hosts"} == titles


def test_google_key_is_named_from_the_code_around_it(scan):
    _cfg, _results, items = scan(strings=("hello", fixtures.GOOGLE), redact=False)
    key = by(items, "api-key")[fixtures.GOOGLE]
    assert (key.provider, key.service, key.confidence) == ("Google", "Google Maps Platform", "likely")
    assert key.name == "MAPS_KEY" and any(p.endswith("Config.java:3") for p in key.locations)
    assert key.tools == ["secrets", "extract"]


@pytest.mark.parametrize(("name", "context", "service", "confidence"), [
    ("google_maps_key", "", "Google Maps Platform", "likely"), ("com.google.android.geo.API_KEY", "", "Google Maps Platform", "likely"),
    ("google_crash_reporting_api_key", "", "Firebase Crashlytics", "likely"), ("google_api_key", "", "Firebase", "likely"),
    ("API_KEY", "class Player { YouTubePlayerView v; }", "YouTube Data API", "guess"),
    ("k", "new GenerativeModel(gemini-pro, k)", "Gemini API", "guess"),
    ("API_KEY", "", "Google Cloud API key, service unknown", "guess"),
])
def test_google_services(name, context, service, confidence):
    item = identify.describe(fixtures.GOOGLE, "google-api-key", "medium", name, context)
    assert (item.service, item.confidence) == (service, confidence) and item.why


def test_every_rule_can_be_explained():
    from argus_mobile.checks.secrets import RULES

    unknown = {r.id for r in RULES} - set(identify.KINDS) - {"google-api-key", "generic-credential"}
    assert not unknown
    assert all(k.category in identify.CATEGORIES for k in identify.KINDS.values())


def test_secrets_stay_hidden_everywhere(scan):
    cfg, results, items = scan(strings=("hello", fixtures.GOOGLE), files={"assets/a.properties": b"db.password=Tr0ub4dor&3\n"})
    data = report.build(archive.inspect(cfg.run_dir.parent / "app.apk"), cfg, results, __import__("datetime").datetime.now())
    report.write(data, cfg.run_dir, ["html", "json", "sarif"])
    PhaseManager([Secrets()], archive.inspect(cfg.run_dir.parent / "app.apk"), cfg)
    for name in ("report.md", "report.html", "report.json", "report.sarif", "state.json"):
        text = (cfg.run_dir / name).read_text()
        for value in (fixtures.GOOGLE, "S3cret!pass", "Tr0ub4dor", "k9Lm2Np4Rs6Tu8Vw"):
            assert value not in text, (name, value)
    assert len(by(items, "password")) == 2, "two passwords must not merge because both are cut short"


def test_the_same_secret_is_reported_once(scan):
    cfg, results, _items = scan(strings=("hello", fixtures.GOOGLE))
    other = PhaseResult("mobsf", findings=[Finding("mobsf-secret", "Possible hardcoded secret", "low", "mobsf",
                                                   evidence=f'"google_maps_key" : "{fixtures.GOOGLE}"', secret=True)])
    results.append(redact.scrub(other, cfg))
    data = report.build(None, cfg, results, __import__("datetime").datetime.now())
    found = [f for f in data["findings"] if "Google Maps" in f["title"]]
    assert len(found) == 1 and set(found[0]["tools"]) == {"secrets", "mobsf"} and found[0]["owasp"] == "M1"


def test_screen_text_is_not_a_secret():
    result = PhaseResult("mobsf", findings=[
        Finding("mobsf-secret", "x", "low", evidence='"login_password" : "Password:"', secret=True),
        Finding("hardcoded_password", "x", "medium", evidence='String PASSWORD_PATTERN = "((?=.*[0-9]).{6,20})";', secret=True)])
    redact.scrub(result, RunConfig())
    assert not result.extracted and [f.severity for f in result.findings] == ["info", "info"]


@pytest.mark.parametrize("text", [
    "1.3.6.1.4.1", "version 4.2.1.9", "icon@2x.png", "http://schemas.android.com/apk/res/android", "com.example.app", "https://example.com/a",
    "http://%s/path", "127.0.0.1", "+1234567890", "/home/runner/work/x", "a.b@c",
])
def test_noise_is_left_out(text):
    assert not list(extract.addresses(text, lambda _at: "f"))


@pytest.mark.parametrize(("text", "category", "value"), [
    ("mail bob@corp-site.io now", "email", "bob@corp-site.io"), ("/Users/janedoe/dev/app/main.m", "username", "janedoe"),
    ("wss://chat.site-x.com/socket", "url", "wss://chat.site-x.com/socket"), ("host 52.10.20.30:8443", "ip", "52.10.20.30:8443"),
    ("https://my-files.s3.amazonaws.com/x", "domain", "my-files.s3.amazonaws.com"), ("api.site-x.co.uk", "domain", "api.site-x.co.uk"),
])
def test_shapes(text, category, value):
    assert (category, value) in {(i.category, i.value) for i in extract.addresses(text, lambda _at: "f")}


def test_password_in_an_address_never_shows_up_as_mail(scan):
    url = "https://admin:S3cretPw9@db.acmebank.net/x"
    cfg, results, items = scan(strings=("hello", url, "192.168.4.17"), java="class A {}", files={
        "assets/config.json": f'{{"maps_api_key":"{fixtures.GOOGLE}","author":"Jane Tester"}}'.encode()})
    # Without decompiled source the code's own text is read.
    cfg.artifacts.clear()
    items = identify.merge([identify.Item(**i) for i in PhaseManager(
        [extract.Extract()], archive.inspect(cfg.run_dir.parent / "app.apk"), cfg).run()[0].extracted] + items)
    assert not by(items, "email") and "db.acmebank.net" in by(items, "domain") and "192.168.4.17" in by(items, "ip")
    assert "Jane Tester" in by(items, "username")
    assert [i.name for i in items if i.category == "credential-url"] == [""]
    assert [(i.service, i.name) for i in items if i.category == "api-key"] == [("Google Maps Platform", "maps_api_key")]
    data = report.build(None, cfg, results, __import__("datetime").datetime.now())
    assert "S3cretPw9" not in json.dumps(data) and "S3cretPw9" not in (cfg.run_dir / "state.json").read_text()


@pytest.mark.parametrize(("name", "value"), [
    ("login_request_source", "edit"), ("preferences_developer_misc_heading", "Miscellaneous"), ("preference_key_login_groups", "groups"),
    ("password_label", "Secret1"), ("password", "Enter your password"), ("username", "user_name"), ("pin", "12"),
])
def test_names_of_settings_are_not_values(name, value):
    assert extract.named(name, value, "f") is None


def test_lists_of_field_names_and_setting_keys_are_not_secrets():
    assert not list(extract.pairs('of("password", "clientCertificateAlias")'))
    assert not list(extract.Extract.keys("notification_slot_1_key", "notification_slot_1_key", "", "f"))
    assert not list(extract.Extract.keys("yearInReviewVisited2025", "preference_key_year_in_review_visited", "", "f"))


def test_key_file(scan):
    _cfg, results, items = scan(files={"assets/client.p12": b"\x30\x82binary"})
    assert "assets/client.p12" in by(items, "private-key")
    assert any(f.id == "CHECK_EXTRACT:key-file" for f in results[1].findings)


def test_long_lists_are_cut(scan):
    text = "\n".join(f"https://h{n}.site-x.com/p" for n in range(extract.PER_CATEGORY + 9)).encode()
    _cfg, results, items = scan(files={"assets/list.txt": text})
    assert len(by(items, "url")) == extract.PER_CATEGORY and "were left out" in results[1].facts["Extraction limits"]


# -- readable copies ----------------------------------------------------------------------------------


def test_readable_files_are_kept_before_any_phase(tmp_path, apk, ipa):
    for app, kind, needle in ((apk, "manifest", 'android:debuggable="true"'), (ipa, "info_plist", "<string>com.example.iosvuln</string>")):
        cfg = RunConfig(run_dir=tmp_path / kind, authorized=True)
        cfg.run_dir.mkdir()
        PhaseManager([], archive.inspect(app), cfg).run()
        info, files = appfiles.load(cfg.run_dir)
        assert needle in open(files[kind]).read()
        assert len(info["sha1"]) == 40 and info["md5"] and info["sha256"]
        assert json.loads((cfg.run_dir / "progress.json").read_text())["finished"]


def test_damaged_app_still_gives_what_can_be_read(tmp_path, apk, monkeypatch):
    monkeypatch.setattr(appfiles.appinfo, "describe", lambda _t: 1 / 0)
    cfg = RunConfig(run_dir=tmp_path)
    appfiles.save(archive.inspect(apk), cfg)
    info, files = appfiles.load(tmp_path)
    assert "error" in info and "manifest" in files


# -- another way when a tool fails ----------------------------------------------------------------------


class Stubborn(Tool):
    id, name, timeout = "stubborn", "Stubborn", 20
    fails = 1

    def run(self, target, config, timeout):
        def way(number):
            def go(limit):
                self.limits.append(limit)
                if number <= self.fails:
                    raise (ToolTimeout if number == 2 else ToolError)(f"no luck {number}")
                return number
            return go

        self.limits = []
        self.first_working(timeout, [(f"way {n}", way(n)) for n in (1, 2, 3)])
        return self.result()


@pytest.mark.parametrize(("fails", "status", "attempts"), [
    (0, Status.SUCCESS, []), (1, Status.SUCCESS, ["way 1: no luck 1", "way 2: worked"]),
    (2, Status.SUCCESS, ["way 1: no luck 1", "way 2: no luck 2", "way 3: worked"]),
    (3, Status.FAILED, ["way 1: no luck 1", "way 2: no luck 2", "way 3: no luck 3"]),
])
def test_other_ways_are_tried_within_one_limit(tmp_path, apk, fails, status, attempts):
    events = []
    tool = Stubborn()
    tool.fails = fails
    manager = PhaseManager([tool], archive.inspect(apk), RunConfig(run_dir=tmp_path, authorized=True),
                           lambda event, _t, result: events.append((event, result.reason if result else None)))
    result = manager.run()[0]
    assert (result.status, result.attempts) == (status, attempts)
    assert tool.limits[0] == pytest.approx(12, abs=0.5) and sum(tool.limits[:1]) <= 20
    assert [e for e in events if e[0] == "step"] == [("step", f"trying again: way {n}") for n in (2, 3)][:min(fails, 2)]


def test_apktool_falls_back_to_other_options_then_to_argus(fake, run, apk):
    fake("apktool", "d = pathlib.Path(args[args.index('-o') + 1]); ok = '--no-res' in args\n"
                    "if not ok: print('brut.androlib.AndrolibException: bad res'); sys.exit(1)\n"
                    "d.mkdir(exist_ok=True); (d / 'AndroidManifest.xml').write_text('x')")
    result = run(static.Apktool, apk)
    assert result.status is Status.SUCCESS and result.attempts[-1] == "code without resources: worked"
    assert result.facts == {"Apktool decode": "resources were left out"}
    fake("apktool", "sys.exit(1)")
    result = run(static.Apktool, apk)
    assert result.status is Status.SUCCESS and "Argus's own" in result.attempts[-1]
    assert "com.example.vuln" in open(result.artifacts["apktool"] + "/AndroidManifest.xml").read()


def test_jadx_retries_in_simple_mode_and_keeps_partial_output(fake, run, apk):
    fake("jadx", "o = pathlib.Path(args[args.index('-d') + 1]) / 'sources'\n"
                 "if 'simple' not in args: print('OutOfMemoryError'); sys.exit(1)\no.mkdir(parents=True); (o / 'A.java').write_text('class A {}')")
    result = run(static.Jadx, apk)
    assert result.status is Status.SUCCESS and "OutOfMemoryError" in result.attempts[0] and "simple mode" in result.attempts[1]
    fake("jadx", "import time\no = pathlib.Path(args[args.index('-d') + 1]) / 'sources'; o.mkdir(parents=True)\n"
                 "[(o / f'A{n}.java').write_text('class A {}') for n in range(60)]\ntime.sleep(60)")
    result = run(static.Jadx, apk, timeout=2)
    assert result.status is Status.SUCCESS and "60 source files" in result.attempts[0]


# -- one problem, one entry ----------------------------------------------------------------------------


def test_the_same_problem_from_several_tools_becomes_one_entry():
    found = [Finding("CHECK_DEBUGGABLE", "App is debuggable", "critical", "misconfig", location="AndroidManifest.xml", evidence="x"),
             Finding("androbugs-DEBUGGABLE", "Android Debug Mode Checking", "high", "androbugs"),
             Finding("mobsf-debug-enabled-for-app", "Debug Enabled For App", "high", "mobsf"),
             Finding("quark-1", "Calculate MD5", "info", "quark"), Finding("quark-2", "Send SMS", "info", "quark")]
    out = report.combine(found, [])
    assert len(out) == 2
    assert out[0]["tools"] == ["misconfig", "androbugs", "mobsf"] and out[0]["severity"] == "critical" and len(out[0]["sources"]) == 3
    assert "Calculate MD5" in out[1]["evidence"]


def test_ios_problems_are_merged_too():
    found = [Finding("CHECK_GET_TASK_ALLOW", "App is debuggable (get-task-allow)", "critical", "misconfig"),
             Finding("ios-get-task-allow", "Any debugger can attach to the app", "high", "ipsw"),
             Finding("mobsf-x", "Application is debuggable (get-task-allow enabled)", "high", "mobsf"),
             Finding("CHECK_ATS", "App Transport Security is turned off", "critical", "misconfig"),
             Finding("mobsf-app-transport-security-allowsarbitraryloads-is-allowed", "App Transport Security AllowsArbitraryLoads is allowed", "high", "mobsf"),
             Finding("ios-uiwebview", "Uses UIWebView, which cannot turn JavaScript off", "low", "ipsw"),
             Finding("mobsf-y", "Binary makes use of UIWebView API", "low", "mobsf"),
             Finding("CHECK_ATS_PARTIAL", "ATS is relaxed: NSAllowsLocalNetworking", "medium", "misconfig")]
    assert [f["tools"] for f in report.combine(found, [])] == [["misconfig", "mobsf"], ["misconfig", "ipsw", "mobsf"], ["misconfig"], ["ipsw", "mobsf"]]


def test_default_password_in_a_program(tmp_path):
    app = fixtures.make_ipa(tmp_path / "a.ipa", files={"Test": b"\xcf\xfa\xed\xfe\0\0admin13412\0administrator1234567\0x admin99\0"})
    cfg = RunConfig(run_dir=tmp_path, authorized=True, redact=False)
    items = report.extracted(PhaseManager([extract.Extract()], archive.inspect(app), cfg).run())
    assert {i.value for i in items if i.category == "password"} == {"admin13412"}


def test_topics_are_complete():
    for topic in topics.TOPICS:
        finding = Finding("x", topic.title, "low", cwe=topic.cwe, masvs=topic.masvs)
        assert owasp.label(finding) in owasp.TOP10, topic.id
        assert topic.impact.endswith(".") and topic.fix.endswith(".")


def test_compiled_names_are_not_random_strings():
    import base64
    import random

    for name in ("_TtC7DVIA_v221JailbreakTestingViewController", "N5realm5_impl18TransactLogHandlerE", "s10Foundation4DataV", "_ZN5realm4util"):
        assert identify.is_symbol(name), name
    rng = random.Random(1)
    keys = [base64.b64encode(rng.randbytes(30)).decode() for _ in range(5000)]
    assert sum(map(identify.is_symbol, keys)) < 10
