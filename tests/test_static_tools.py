"""Adapters against recorded output from the real tools. Fake binaries stand in for them."""

import json
import os
from pathlib import Path

import fixtures
import pytest

from argus_mobile import archive, installer
from argus_mobile.manager import PhaseManager
from argus_mobile.model import RunConfig, Status
from argus_mobile.tools import registry, static
from argus_mobile.tools.common import own_code


def by_id(result):
    assert result.status is Status.SUCCESS, result.reason
    return {f.id: f for f in result.findings}


def test_every_missing_tool_is_skipped_with_a_hint(monkeypatch, tmp_path, apk):
    """TC-10 and T40: with nothing installed the built-in checks still work."""
    monkeypatch.setenv("PATH", str(tmp_path))
    config = RunConfig(run_dir=tmp_path, authorized=True)
    out = {r.id: r for r in PhaseManager(registry(), archive.inspect(apk), config).run()}
    assert out["misconfig"].findings and out["secrets"].status is Status.SUCCESS
    for tool in static.STATIC:
        if "android" in tool.platforms:
            assert out[tool.id].code == "SKIPPED_TOOL_MISSING"
            assert "install" in out[tool.id].reason


def test_apktool(fake, run, apk):
    fake("apktool", "d = pathlib.Path(args[args.index('-o') + 1]); d.mkdir(); (d / 'AndroidManifest.xml').write_text('x')")
    assert run(static.Apktool, apk).artifacts["apktool"].endswith("apktool/decoded")
    fake("apktool", "print('brut.common.BrutException: bad'); sys.exit(1)")
    result = run(static.Apktool, apk)
    assert result.status is Status.SUCCESS and "BrutException" in result.attempts[0]


JADX = """
d = pathlib.Path(args[args.index('-d') + 1]) / 'sources' / 'com' / 'app'
d.mkdir(parents=True); (d / 'A.java').write_text('class A {}')
print('ERROR - finished with errors, count: 7'); sys.exit(3)
"""


def test_jadx_partial_failure_is_still_a_success(fake, run, apk):
    fake("jadx", JADX)
    result = run(static.Jadx, apk)
    assert result.status is Status.SUCCESS and result.facts["Methods JADX could not decompile"] == 7
    fake("jadx", "print('ERROR - no dex')")
    assert run(static.Jadx, apk).status is Status.FAILED


def test_apksigner(fake, run, apk):
    fake("apksigner", "print('Verifies\\nSigner #1 certificate DN: CN=A\\nSigner #1 key algorithm: RSA\\n"
                      "Signer #1 key size (bits): 1024')")
    result = run(static.Apksigner, apk)
    assert by_id(result)["weak-signing-key"].severity == "medium" and result.facts == {"Signer": "CN=A"}
    fake("apksigner", "print('DOES NOT VERIFY\\nERROR: JAR signer CERT.RSA: bad digest'); sys.exit(1)")
    assert "bad digest" in by_id(run(static.Apksigner, apk))["signature-invalid"].evidence


def test_apkid(fake, run, apk):
    out = {"files": [{"filename": "x.apk!classes.dex", "matches": {"packer": ["Jiagu"], "compiler": ["r8"]}}]}
    fake("apkid", f"print('warning'); print(json.dumps({out!r}))")
    result = run(static.Apkid, apk)
    assert by_id(result)["apkid-packer"].evidence == "Jiagu" and result.facts["Compiler"] == "r8"


def test_quark(fake, run, apk):
    crimes = [{"rule": "00143.json", "crime": "Send SMS", "label": ["sms"], "confidence": "100%"},
              {"rule": "00001.json", "crime": "Maybe", "label": [], "confidence": "40%"}]
    data = {"threat_level": "High Risk", "total_score": 2, "crimes": crimes}
    fake("quark", f"pathlib.Path(args[args.index('-o') + 1]).write_text(json.dumps({data!r}))")
    found = by_id(run(static.Quark, apk))
    assert list(found) == ["quark-00143"] and "confidence 100%; labels: sms" in found["quark-00143"].evidence


def test_mobsfscan_needs_source_and_ranks_library_code_lower(fake, run, apk, tmp_path):
    fake("mobsfscan", """
root = args[-1]
def hit(path, text): return {'file_path': f'{root}/{path}', 'match_lines': [4, 4], 'match_string': text}
meta = {'severity': 'ERROR', 'masvs': 'MSTG-CRYPTO-3', 'cwe': 'CWE-649: x', 'description': 'd'}
json.dump({'errors': [], 'results': {
  'cbc_padding_oracle': {'metadata': meta, 'files': [hit('com/app/A.java', 'AES/CBC')]},
  'weak_hash': {'metadata': meta, 'files': [hit('com/google/B.java', 'MD5')]},
  'hardcoded_password': {'metadata': meta, 'files': [hit('com/app/C.java', 'pw = "hunter2hunter2"')]},
  'no_pinning': {'metadata': {**meta, 'severity': 'INFO'}},
  'android_prevent_screenshot': {'metadata': {**meta, 'severity': 'INFO'}}}}, open(args[args.index('-o') + 1], 'w'))
""")
    result = run(static.Mobsfscan, apk)
    assert result.status is Status.SKIPPED and "JADX" in result.reason
    src = tmp_path / "src"
    src.mkdir()
    found = by_id(run(static.Mobsfscan, apk, artifacts={"jadx_sources": str(src)}))
    assert found["cbc_padding_oracle"].severity == "high" and found["cbc_padding_oracle"].location == "com/app/A.java:4"
    assert found["weak_hash"].severity == "info" and "library" in found["weak_hash"].title
    assert "hunter2" not in found["hardcoded_password"].evidence
    assert found["no_pinning"].severity == "info"
    assert found["android_prevent_screenshot"].title == "Screenshots are not blocked"


def test_mobsfscan_without_semgrep_is_a_failure_not_a_clean_result(fake, run, apk, tmp_path):
    fake("mobsfscan", "json.dump({'errors': ['semgrep not found. Install'], 'results': {}}, open(args[args.index('-o') + 1], 'w'))")
    result = run(static.Mobsfscan, apk, artifacts={"jadx_sources": str(tmp_path)})
    assert result.status is Status.FAILED and "semgrep" in result.reason


def test_trufflehog_never_verifies(fake, run, apk):
    hit = {"DetectorName": "Stripe", "Raw": "sk_live_" + "a1b2c3d4e5f6", "SourceMetadata": {"Data": {"Filesystem": {"file": "F", "line": 3}}}}
    fake("trufflehog", f"assert '--no-verification' in args and '--no-update' in args\nh = {hit!r}\n"
                       "h['SourceMetadata']['Data']['Filesystem']['file'] = args[-1] + '/assets/a.js'\nprint(json.dumps(h)); print(json.dumps(h))")
    result = run(static.Trufflehog, apk)
    found = result.findings
    assert len(found) == 1 and found[0].location == "assets/a.js:3" and found[0].evidence.endswith("[redacted]")


def test_radare2_android(fake, run, tmp_path, apk):
    fake("rabin2", "print(json.dumps({'info': {'canary': 'bad' not in args[-1], 'nx': True, 'relro': 'full'}}))")
    assert "no native libraries" in run(static.Radare2, apk).reason
    path = fixtures.make_apk(tmp_path / "n.apk", files={f"lib/{abi}/lib{n}.so": b"x" for abi in ("arm64-v8a", "x86") for n in ("ok", "bad")})
    found = by_id(run(static.Radare2, path))
    assert found["native-canary"].evidence == "1 of 2 libraries" and found["native-canary"].location == "lib/arm64-v8a/libbad.so"


def test_radare2_ios(fake, run, tmp_path, ipa):
    fake("rabin2", """
if '-Ij' in args: print(json.dumps({'info': {'crypto': True, 'pic': False, 'canary': False, 'lang': 'objc', 'class': 'MACH064', 'arch': 'arm', 'bits': 64}}))
else: print(json.dumps({'imports': [{'name': '_strcpy'}, {'name': 'CC_MD5'}]}))
""")
    assert "executable (Test) is not in the IPA" in run(static.Radare2, ipa).reason
    path = fixtures.make_ipa(tmp_path / "b.ipa", files={"Test": b"x"})
    assert set(by_id(run(static.Radare2, path))) == {"fairplay", "no-pie", "no-canary", "no-arc", "unsafe-functions", "weak-hash"}


def test_executable_name_cannot_leave_the_folder(fake, run, tmp_path):
    fake("rabin2", "print('{}')")
    path = fixtures.make_ipa(tmp_path / "e.ipa", {"CFBundleIdentifier": "a", "CFBundleExecutable": "../../../../../../etc/passwd"})
    assert run(static.Radare2, path).status is Status.SKIPPED


ANDROBUGS = """
r = pathlib.Path(args[0]) / 'report'; r.mkdir()
(r / 'a.txt').write_text('''header
------------------------------------------------
[Critical] <Debug> Android Debug Mode Checking (Vector ID: DEBUGGABLE):
           DEBUG mode is ON
           second line
[Notice]  Adb Backup (Vector ID: ALLOW_BACKUP):
           backup
[Info] <SSL> Fine (Vector ID: OK):
           ok
------------------------------------------------------------
AndroBugs analyzing time: 1
''')
"""


def test_androbugs(fake, run, apk):
    fake("androbugs", ANDROBUGS)
    found = by_id(run(static.Androbugs, apk))
    assert {k: v.severity for k, v in found.items()} == {"androbugs-DEBUGGABLE": "high", "androbugs-ALLOW_BACKUP": "low"}
    assert found["androbugs-DEBUGGABLE"].description == "DEBUG mode is ON second line"
    assert "analyzing time" not in found["androbugs-ALLOW_BACKUP"].description


def test_stacoan(fake, run, apk):
    src = Path(os.environ["ARGUS_HOME"]) / "opt/stacoan/src"
    src.mkdir(parents=True)
    (src / "config.ini").write_text("[a]")
    fake("stacoan", "d = pathlib.Path('target_apk/report'); d.mkdir(parents=True)\n"
                    "(d / 'start.html').write_text('<i class=\"material-icons grade-60\">beenhere</i>ServerSocket : 3</div>')")
    result = run(static.Stacoan, apk)
    assert result.findings[0].severity == "low" and "3 matches" in result.findings[0].evidence
    fake("stacoan", "print(\"cannot access local variable 'sorted_tosort'\"); sys.exit(1)")
    assert run(static.Stacoan, apk).status is Status.SUCCESS


@pytest.mark.parametrize("offline", [True, False])
def test_apkhunt_is_told_whether_it_may_use_the_network(fake, run, apk, offline):
    item = {"id": "R", "rule_title": "Exported", "severity": "Medium", "masvs": "MASVS-PLATFORM", "line": 3,
            "file": "target_x/jadx_output/resources/AndroidManifest.xml", "code": "<a/>"}
    fake("apkhunt", f"assert os.environ['ARGUS_OFFLINE'] == '{int(offline)}'\n"
                    f"pathlib.Path(args[1]).write_text(json.dumps({{'findings': [{item!r}, {item!r}]}}))")
    result = run(static.Apkhunt, apk, offline=offline)
    assert result.status is Status.SUCCESS, result.reason
    assert [(f.title, f.masvs, f.location) for f in result.findings] == [
        ("Exported (2 places)", "MASVS-PLATFORM", "AndroidManifest.xml:3")]


def test_ohmyg0sh(fake, run, apk):
    data = {"results": [{"name": "LinkFinder", "matches": ['"/login"']}, {"name": "Google_API", "matches": [fixtures.GOOGLE]}]}
    fake("ohmyg0sh", f"(pathlib.Path(args[0]) / 'result.json').write_text(json.dumps({data!r}))")
    found = by_id(run(static.Ohmyg0sh, apk))
    assert found["ohmyg0sh-linkfinder"].severity == "info" and fixtures.GOOGLE not in found["ohmyg0sh-google_api"].evidence


@pytest.mark.parametrize("body", ["pass", "print('not json')", "sys.exit(9)", "os.write(1, bytes(range(256)) * 50)"])
def test_garbage_from_any_tool_fails_only_that_phase(fake, tmp_path, apk, body):
    for tool in static.STATIC:
        fake(tool.binaries[0], body)
    config = RunConfig(run_dir=tmp_path, authorized=True, artifacts={"jadx_sources": str(tmp_path)})
    results = PhaseManager(registry(), archive.inspect(apk), config).run()
    assert {r.id: r.status for r in results}["misconfig"] is Status.SUCCESS
    assert all(r.status in (Status.FAILED, Status.SUCCESS, Status.SKIPPED) for r in results)
    assert {r.id: r.status for r in results}["jadx"] is Status.FAILED


# -- installer ----------------------------------------------------------------------------------------


def test_installer_continues_after_a_failure_and_does_not_repeat_work(monkeypatch, capsys):
    calls = []

    def good():
        calls.append("good")
        installer.wrapper("good", "exit 0")
        return "1.0"

    def bad():
        raise installer.InstallError("site is down")

    monkeypatch.setattr(installer, "RECIPES", {
        "bad": installer.Recipe("core", bad), "good": installer.Recipe("core", good, "pypi:good", "good")})
    assert installer.install(["core"]) == {"bad": "site is down"}
    assert installer.install(["good"]) == {} and calls == ["good"]
    monkeypatch.setattr(installer.versions, "latest", lambda _s: "1.0")
    installer.install(["good"], update=True)
    assert calls == ["good"]
    monkeypatch.setattr(installer.versions, "latest", lambda _s: "1.1")
    installer.install(["good"], update=True, dry_run=True)
    assert calls == ["good"]
    installer.install(["good"], update=True)
    assert calls == ["good", "good"]
    (Path(os.environ["ARGUS_HOME"]) / "bin/good").unlink()
    installer.install(["good"])
    assert len(calls) == 3
    assert "site is down" in capsys.readouterr().out


def test_installer_names():
    assert installer.select(["objection", "mitmproxy"]) == ["frida"]
    assert "jadx" in installer.select([]) and "mobsf" not in installer.select([])
    with pytest.raises(installer.InstallError, match="nothing called"):
        installer.select(["qualmly"])


def test_failed_download_keeps_the_old_copy(monkeypatch):
    old = installer.opt("jadx")
    old.mkdir(parents=True)
    (old / "keep").write_text("x")
    monkeypatch.setattr(installer, "download", lambda *_: (_ for _ in ()).throw(installer.InstallError("cut off")))
    with pytest.raises(installer.InstallError):
        installer.fetch("https://x/y.zip", "jadx")
    assert (old / "keep").exists() and [p.name for p in installer.opt().iterdir()] == ["jadx"]


def test_every_installable_phase_has_a_recipe():
    for tool in static.STATIC:
        assert tool.hint or installer.ALIASES.get(tool.id, tool.id) in installer.RECIPES, tool.id


def test_json_helpers():
    assert json.dumps(list(static.json_lines('x\n{"a": 1}\n{bad\n'))) == '[{"a": 1}]'


def test_own_code_leaves_libraries_out(tmp_path):
    for name in ("com/bank/a/A.java", "com/bank/B.java", "com/google/gms/G.java", "org/x/X.java", "androidx/Y.java"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).touch()
    assert own_code(tmp_path) == [tmp_path / "com/bank", tmp_path / "org"]
    assert own_code(tmp_path / "org") == [tmp_path / "org"]


def test_own_code_scans_everything_when_there_is_only_library_code(tmp_path):
    (tmp_path / "androidx").mkdir()
    (tmp_path / "androidx" / "Y.java").touch()
    assert own_code(tmp_path) == [tmp_path]


def test_retire_names_the_library_and_its_fixed_version(fake, run, tmp_path, apk):
    fake("retire", """
assert args[args.index('--jsrepo') + 1].endswith('vulnerabilities.json')
root = args[args.index('--path') + 1]
def bug(level, below, **ids): return {'severity': level, 'identifiers': {'summary': 'XSS', **ids}, **({'below': below} if below else {})}
json.dump({'data': [
  {'file': root + '/assets/www/jquery.js', 'results': [{'component': 'jquery', 'version': '2.1.4', 'vulnerabilities': [
      bug('medium', '3.10.0', CVE=['CVE-2020-1']), bug('low', '3.9.0', githubID='GHSA-x')]}]},
  {'file': root + '/assets/www/copy.js', 'results': [{'component': 'jquery', 'version': '2.1.4', 'vulnerabilities': [bug('medium', '3.10.0')]}]},
  {'file': root + '/assets/www/angular.js', 'results': [{'component': 'angularjs', 'version': '1.5.0', 'vulnerabilities': [bug('high', None), bug('low', '1.999')]}]},
  {'file': root + '/assets/www/safe.js', 'results': [{'component': 'vue', 'version': '3.5.0'}]}]},
  open(args[args.index('--outputpath') + 1], 'w'))
sys.exit(13)""")
    assert "argus install retire" in run(static.Retire, apk).reason
    known = Path(os.environ["ARGUS_HOME"]) / "opt" / "retire" / "vulnerabilities.json"
    known.parent.mkdir(parents=True)
    known.write_text("{}")
    assert "no JavaScript" in run(static.Retire, apk).reason
    result = run(static.Retire, fixtures.make_apk(tmp_path / "js.apk", files={"assets/www/jquery.js": b"x"}))
    found = by_id(result)
    assert set(found) == {"retire-jquery", "retire-angularjs"} and result.status is Status.SUCCESS
    jquery = found["retire-jquery"]
    assert jquery.severity == "medium" and jquery.recommendation == "Update jquery to 3.10.0 or newer."
    assert "CVE-2020-1, GHSA-x" in jquery.evidence and "copy.js" in jquery.location and "assets/www/jquery.js" in jquery.location
    assert found["retire-angularjs"].severity == "high" and "no fixed version" in found["retire-angularjs"].recommendation


def test_an_old_node_gets_a_newer_one_beside_it(fake, monkeypatch):
    fake("npm", "pass")
    fake("node", "print('v18.19.1')")
    assert installer.node() is None
    fake("node", "print('v12.22.9')")
    asked = []

    def fetch(url, name):
        asked.append(url)
        program = installer.opt(name) / "node-v26" / "bin" / "node"
        program.parent.mkdir(parents=True)
        program.write_text("#!/bin/sh\necho v26.1.0\n")
        program.chmod(0o755)
        return installer.opt(name)

    monkeypatch.setattr(installer, "fetch", fetch)
    monkeypatch.setattr(installer.versions, "_open", lambda url: (url, '[{"version": "v27.0.0", "lts": false}, {"version": "v26.1.0", "lts": "X"}]'))
    first = installer.node()
    assert first == installer.opt("node") / "node-v26" / "bin" and "/v26.1.0/node-v26.1.0-linux-" in asked[0]
    assert installer.node() == first and len(asked) == 1
