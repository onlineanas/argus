import json
import os
from pathlib import Path

import fixtures
import pytest

from argus_mobile import settings
from argus_mobile.model import Status
from argus_mobile.tools import advanced, registry


@pytest.fixture
def native_apk(tmp_path):
    return fixtures.make_apk(tmp_path / "n.apk", files={"lib/x86/libown.so": b"x", "lib/x86/libflutter.so": b"x"})


def test_advanced_phases_are_off_until_asked_for(run, apk):
    for tool in advanced.ADVANCED:
        assert run(tool, apk, offline=False, api_keys={"appsweep": "k"}).code == "SKIPPED_NOT_OPTED_IN"


def test_ghidra(fake, run, apk, native_apk):
    fake("analyzeHeadless", "p = args[args.index('-postScript') + 2]; n = pathlib.Path(args[args.index('-import') + 1]).name\n"
                            "open(p, 'a').write(f'{n}\\timport\\tstrcpy\\n{n}\\timport\\tptrace\\n{n}\\tjni\\tJNI_OnLoad\\n')")
    assert "no native libraries" in run(advanced.Ghidra, apk, enabled={"ghidra"}).reason
    result = run(advanced.Ghidra, native_apk, enabled={"ghidra"})
    assert [f.evidence for f in result.findings] == ["libown.so: strcpy", "ptrace is imported"]
    assert result.facts == {"Binaries disassembled": "1", "JNI entry points": "1"}


def test_ida_uses_ida_home_and_is_never_offered_for_download(fake, run, native_apk, tmp_path, monkeypatch):
    result = run(advanced.IdaPro, native_apk, enabled={"ida"})
    assert result.code == "SKIPPED_TOOL_MISSING" and "license" in result.reason
    fake("idat", "script = next(a for a in args if a.startswith('-S'))\nopen(script.split()[-1], 'a').write('libown.so\\timport\\tsystem\\n')")
    monkeypatch.setenv("IDA_HOME", str(Path(os.environ["ARGUS_HOME"]) / "bin"))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    assert run(advanced.IdaPro, native_apk, enabled={"ida"}).findings[0].evidence == "libown.so: system"


def test_mariana_trench(fake, run, apk, tmp_path):
    fake("mariana-trench", """
out = pathlib.Path(args[args.index('--output-directory') + 1])
(out / 'metadata.json').write_text(json.dumps({'codes': {'1': 'Input flows into SQL'}}))
issue = lambda path, line: {'rule': 1, 'position': {'path': path, 'line': line}}
rows = [{'method': 'Lcom/a/B;.q:()V', 'issues': [issue('com/a/B.java', 3), issue('com/a/B.java', 3), issue('com/a/C.java', 4)]},
        {'method': 'x', 'issues': [issue('com/google/X.java', 1)]}, {'method': 'y'}]
(out / 'model@0.json').write_text('// header\\n' + '\\n'.join(map(json.dumps, rows)))
""")
    jar = tmp_path / "android.jar"
    jar.write_text("")
    source = {"jadx_sources": str(tmp_path)}
    assert "android.jar" in run(advanced.MarianaTrench, apk, enabled={"mariana-trench"}, artifacts=source).reason
    options = {"android_jar": str(jar)}
    assert "JADX" in run(advanced.MarianaTrench, apk, enabled={"mariana-trench"}, options=options).reason
    found = run(advanced.MarianaTrench, apk, enabled={"mariana-trench"}, options=options, artifacts=source).findings
    assert [(f.severity, f.location) for f in found] == [("medium", "com/a/B.java:3, com/a/C.java:4"), ("info", "com/google/X.java:1")]


def test_appshark(fake, run, apk):
    fake("appshark", """
out = pathlib.Path(json.loads(open(args[0]).read())['out']); out.mkdir()
(out / 'results.json').write_text(json.dumps({'SecurityInfo': {'FileRisk': {'unZipSlip': {'name': 'unZipSlip', 'detail': 'd',
  'vulners': [{'details': {'position': '<com.a.B: void x()>'}}]}}}}))
""")
    assert "rule files are missing" in run(advanced.Appshark, apk, enabled={"appshark"}).reason
    rules = Path(os.environ["ARGUS_HOME"]) / "opt/appshark-rules/config/rules"
    rules.mkdir(parents=True)
    (rules / "unZipSlip.json").write_text("{}")
    finding = run(advanced.Appshark, apk, enabled={"appshark"}).findings[0]
    assert (finding.severity, finding.location) == ("medium", "com.a.B: void x()")


def test_appsweep_needs_every_consent(fake, run, apk):
    """TC: a commercial upload service needs opt-in, online, a key and permission to upload."""
    fake("guardsquare", "assert os.environ['APPSWEEP_API_KEY'] == 'k3y' and 'k3y' not in args\nprint('build-123456')")
    ready = {"enabled": {"appsweep"}, "offline": False, "api_keys": {"appsweep": "k3y"}, "allow_upload": True}
    for missing, code in (({"enabled": set()}, "SKIPPED_NOT_OPTED_IN"), ({"offline": True}, "SKIPPED_OFFLINE"),
                          ({"api_keys": {}}, "SKIPPED_NO_API_KEY"), ({"allow_upload": False}, "SKIPPED_NOT_APPLICABLE")):
        assert run(advanced.AppSweep, apk, **ready | missing).code == code
    assert run(advanced.AppSweep, apk, **ready).facts["AppSweep results"].endswith("/builds/build-123456")


def test_a_tool_from_the_settings_file(fake, tmp_path, apk):
    """TC-25: add a tool without touching the code."""
    from argus_mobile import archive
    from argus_mobile.manager import PhaseManager
    from argus_mobile.model import RunConfig

    fake("mytool", "assert args == ['; rm -rf /', os.environ['TARGET']]\nprint('BAD: one\\nfine\\nBAD: two')")
    os.environ["TARGET"] = str(archive.inspect(apk).path)
    spec = {"id": "mytool", "command": ["mytool", "; rm -rf /", "{target}"],
            "findings": [{"pattern": "^BAD: .*", "title": "Bad thing", "severity": "high"}]}
    tools = [t for t in registry([spec]) if t.id == "mytool"]
    config = RunConfig(run_dir=tmp_path, authorized=True, enabled={"mytool"})
    result = PhaseManager(tools, archive.inspect(apk), config).run()[0]
    assert result.status is Status.SUCCESS, result.reason
    assert (result.findings[0].severity, result.findings[0].evidence) == ("high", "BAD: one, BAD: two")
    del os.environ["TARGET"]


@pytest.mark.parametrize("spec", [
    "x", {"id": "jadx", "command": ["a"]}, {"id": "Bad Id", "command": ["a"]}, {"id": "a", "command": "a b"}, {"id": "a", "command": []},
    {"id": "a", "command": ["a"], "platforms": ["windows"]}, {"id": "a", "command": ["a"], "timeout": 0},
    {"id": "a", "command": ["a"], "surprise": 1}, {"id": "a", "command": ["a"], "findings": [{"pattern": "(", "title": "x"}]},
])
def test_bad_tool_definitions_are_explained(spec):
    with pytest.raises(settings.ConfigError, match="external_tools"):
        registry([spec])


def test_every_phase_is_described():
    """TC-24: license, tier and purpose are known for every tool."""
    tools = registry()
    assert len({t.id for t in tools}) == len(tools) >= 30
    for tool in tools:
        assert tool.name and tool.license and tool.summary and tool.platforms and tool.timeout > 0, tool.id
        if tool.commercial:
            assert tool.opt_in and "argus install" not in tool.install_hint()
    assert json.dumps([t.id for t in tools])
