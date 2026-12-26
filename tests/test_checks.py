"""The two built-in checks, plus signing and technology detection."""

import datetime as dt
import struct

import fixtures
import pytest

from argus_mobile import archive
from argus_mobile.checks import misconfig, secrets, signing, techstack
from argus_mobile.model import RunConfig


def ids(findings):
    return {f.id: f.severity for f in findings}


def manifest(app, sdk=None, children=()):
    return ("manifest", {":package": "a.b"}, [("uses-sdk", sdk or {"minSdkVersion": 28, "targetSdkVersion": 34}),
                                              ("application", {"allowBackup": False, **app}, list(children))])


def android(tmp_path, tree, files=None):
    return misconfig.check_android(fixtures.make_apk(tmp_path / "t.apk", tree, files))


def test_vulnerable_apk(apk):
    found = ids(misconfig.check_android(apk))
    assert found == {"CHECK_MIN_SDK": "high", "CHECK_DEBUGGABLE": "critical", "CHECK_ALLOW_BACKUP": "medium",
                     "CHECK_CLEARTEXT": "high", "CHECK_EXPORTED": "high"}
    exported = next(f for f in misconfig.check_android(apk) if f.id == "CHECK_EXPORTED")
    assert exported.evidence == ".Admin"  # not the launcher, not the guarded service
    debug = next(f for f in misconfig.check_android(apk) if f.id == "CHECK_DEBUGGABLE")
    assert debug.masvs == "MASVS-RESILIENCE-2"


def test_clean_apk(tmp_path):
    assert android(tmp_path, fixtures.CLEAN) == []


def test_missing_values_use_android_defaults(tmp_path):
    found = ids(android(tmp_path, ("manifest", {":package": "a"}, [("application", {})])))
    assert found == {"CHECK_MIN_SDK": "medium", "CHECK_ALLOW_BACKUP": "medium", "CHECK_CLEARTEXT": "high"}


@pytest.mark.parametrize(("target", "hit"), [(27, True), (28, False)])
def test_cleartext_default_changed_in_api_28(tmp_path, target, hit):
    found = ids(android(tmp_path, manifest({}, {"minSdkVersion": 24, "targetSdkVersion": target})))
    assert ("CHECK_CLEARTEXT" in found) is hit


@pytest.mark.parametrize(("target", "hit"), [(30, True), (31, False)])
def test_intent_filter_exports_only_before_api_31(tmp_path, target, hit):
    receiver = ("receiver", {"name": ".R"}, [("intent-filter", {}, [("action", {"name": "x"})])])
    found = ids(android(tmp_path, manifest({}, {"minSdkVersion": 24, "targetSdkVersion": target}, [receiver])))
    assert ("CHECK_EXPORTED" in found) is hit


def test_network_security_config_is_found_under_any_name(tmp_path):
    config = fixtures.axml(("network-security-config", {}, [
        ("base-config", {":cleartextTrafficPermitted": "true"}, [
            ("trust-anchors", {}, [("certificates", {":src": "user"})])]),
        ("debug-overrides", {}, [("trust-anchors", {}, [("certificates", {":src": "user"})])])]))
    found = android(tmp_path, manifest({}), {"res/aB.xml": config})
    assert ids(found) == {"CHECK_NSC_CLEARTEXT": "high", "CHECK_NSC_USER_CA": "high"}
    assert len(found) == 2 and found[0].location == "res/aB.xml"


def test_network_security_config_overrides_the_flag(tmp_path):
    config = fixtures.axml(("network-security-config", {}, [("base-config", {":cleartextTrafficPermitted": "false"})]))
    assert android(tmp_path, manifest({"usesCleartextTraffic": True}), {"res/xml/n.xml": config}) == []


def test_vulnerable_ipa(ipa):
    assert ids(misconfig.check_ios(ipa)) == {
        "CHECK_ATS": "critical", "CHECK_FILE_SHARING": "medium", "CHECK_URL_SCHEMES": "low",
        "CHECK_GET_TASK_ALLOW": "critical"}


def test_clean_ipa(tmp_path):
    path = fixtures.make_ipa(tmp_path / "c.ipa", {"CFBundleIdentifier": "a.b"}, fixtures.profile(False))
    assert misconfig.check_ios(path) == []


def test_ats_exceptions(tmp_path):
    plist = {"NSAppTransportSecurity": {"NSAllowsArbitraryLoadsInWebContent": True, "NSExceptionDomains": {
        "old.example": {"NSExceptionMinimumTLSVersion": "TLSv1.0"}, "ok.example": {}, "bad": "not a dict"}}}
    found = misconfig.check_ios(fixtures.make_ipa(tmp_path / "e.ipa", plist))
    assert ids(found) == {"CHECK_ATS_PARTIAL": "medium", "CHECK_ATS_EXCEPTION": "medium"}
    assert "old.example" in found[1].title


@pytest.mark.parametrize("bad", [{"NSAppTransportSecurity": "x"}, {"CFBundleURLTypes": ["x"]}, {"CFBundleURLTypes": "x"}])
def test_odd_plist_types_do_not_crash(tmp_path, bad):
    misconfig.check_ios(fixtures.make_ipa(tmp_path / "o.ipa", bad))


# -- secrets ------------------------------------------------------------------------------------------


def sweep(path, kind=None):
    return secrets.Secrets().run(archive.inspect(path, kind), RunConfig(), 60).findings


def test_planted_secrets_in_apk(tmp_path):
    path = fixtures.make_apk(tmp_path / "s.apk", strings=["x", fixtures.AWS, fixtures.RANDOM],
                             files={"assets/key.pem": fixtures.PRIVATE.encode(),
                                    "assets/config.json": b'{"maps": "%s"}' % fixtures.GOOGLE.encode()})
    found = {f.id.split(":")[1]: f for f in sweep(path)}
    assert set(found) == {"aws-access-key", "private-key", "google-api-key", "high-entropy"}
    assert found["high-entropy"].severity == "low"
    assert found["aws-access-key"].evidence == fixtures.AWS and found["aws-access-key"].secret
    assert found["private-key"].location == "assets/key.pem:1"


@pytest.mark.parametrize("length", [48, 65, 97, 122])
def test_dex_length_prefix_does_not_hide_a_secret(tmp_path, length):
    # In a DEX file the length byte before a string of this size is itself a letter or digit.
    text = fixtures.GOOGLE + "/" + "p" * (length - len(fixtures.GOOGLE) - 1)
    found = sweep(fixtures.make_apk(tmp_path / "d.apk", strings=[text]))
    assert [f.evidence for f in found] == [fixtures.GOOGLE]


def test_secrets_in_binary_plist(tmp_path):
    path = fixtures.make_ipa(tmp_path / "p.ipa", {"CFBundleIdentifier": "a", "MapsKey": fixtures.GOOGLE})
    assert [f.evidence for f in sweep(path)] == [fixtures.GOOGLE]


def test_plain_file_gives_pattern_and_line(tmp_path):
    path = tmp_path / "secrets.txt"
    path.write_text(f"one\naws={fixtures.AWS}\ngoogle={fixtures.GOOGLE}\n{fixtures.PRIVATE}\n")
    found = {f.id.split(":")[1]: f.location for f in sweep(path, "file")}
    assert found == {"aws-access-key": "secrets.txt:2", "google-api-key": "secrets.txt:3", "private-key": "secrets.txt:4"}


CLEAN = b"""
password = "@string/password_hint"  api_key: "YOUR_API_KEY_HERE"  token = "changeme"
Landroid/support/v7/widget/AppCompatAutoCompleteTextView$SavedState;
com.example.very.long.package.name.that.goes.on.and.on.MainActivity
d41d8cd98f00b204e9800998ecf8427e  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/
https://example.com/path?user=me  http://schemas.android.com/apk/res/android
"""


def test_clean_text_has_no_hits():
    assert secrets.scan_bytes("a.txt", CLEAN) == []


def test_repeated_secret_is_one_finding(tmp_path):
    path = fixtures.make_apk(tmp_path / "r.apk", files={f"assets/{i}.txt": fixtures.AWS.encode() for i in range(3)})
    found = sweep(path)
    assert len(found) == 1 and found[0].location.count("assets/") == 3


def test_size_caps_are_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(secrets, "FILE_LIMIT", 1000)
    monkeypatch.setattr(secrets, "COUNT_LIMIT", 5)
    path = fixtures.make_apk(tmp_path / "b.apk", files={f"assets/{i}.bin": b"\0" * 5000 for i in range(20)})
    note = sweep(path)[-1]
    assert note.severity == "info" and "were not read" in note.evidence and "only in part" in note.evidence


def test_zip_bomb_is_bounded(tmp_path):
    path = fixtures.make_apk(tmp_path / "z.apk", files={"assets/bomb": b"\0" * (secrets.FILE_LIMIT + 10)})
    assert "only in part" in sweep(path)[-1].evidence


# -- signing ------------------------------------------------------------------------------------------


def add_block(path, *pairs):
    """Insert an APK Signing Block in front of the central directory."""
    data = path.read_bytes()
    end = data.rfind(b"PK\x05\x06")
    directory = struct.unpack_from("<I", data, end + 16)[0]
    body = b"".join(struct.pack("<QI", len(v) + 4, k) + v for k, v in pairs)
    size = len(body) + 24
    block = struct.pack("<Q", size) + body + struct.pack("<Q", size) + signing.MAGIC
    tail = bytearray(data[directory:])
    struct.pack_into("<I", tail, end - directory + 16, directory + len(block))
    path.write_bytes(data[:directory] + block + tail)


def test_v1_only_is_flagged(tmp_path):
    path = fixtures.make_apk(tmp_path / "v1.apk", files={"META-INF/CERT.RSA": b"x"})
    schemes, found = signing.check_android(path)
    assert schemes == ["v1"] and ids(found) == {"CHECK_SIGNING_V1_ONLY": "high"}


def test_v2_v3_and_debug_certificate(tmp_path):
    path = fixtures.make_apk(tmp_path / "v2.apk")
    add_block(path, (0x7109871A, b"CN=Android Debug"), (0xF05368C0, b"y"))
    schemes, found = signing.check_android(path)
    assert schemes == ["v2", "v3"] and ids(found) == {"CHECK_DEBUG_CERT": "high"}
    assert archive.inspect(path).platform == "android"  # still a valid zip


def test_unsigned(apk):
    assert ids(signing.check_android(apk)[1]) == {"CHECK_UNSIGNED": "medium"}


def test_ios_profile(tmp_path):
    path = fixtures.make_ipa(tmp_path / "x.ipa", provision=fixtures.profile(True, dt.datetime(2021, 1, 1)))
    facts, found = signing.check_ios(path)
    assert "get-task-allow" in facts["entitlements"] and "2021" in facts["valid"]
    assert ids(found) == {"CHECK_PROFILE_EXPIRED": "low"}


def test_technology_detection():
    assert techstack.detect(["lib/arm64-v8a/libflutter.so"]) == ["Flutter"]
    assert techstack.detect(["assets/index.android.bundle", "lib/x86/libhermes.so"]) == ["React Native", "Hermes engine"]
    assert techstack.detect(["classes.dex"]) == []
