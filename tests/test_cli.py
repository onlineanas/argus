"""The wizard and the command line, driven the way a user would."""

import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import fixtures
import pytest

from argus_mobile import cli, devices, settings, versions, wizard
from argus_mobile.model import RunConfig
from argus_mobile.tools.base import Tool


@pytest.fixture(autouse=True)
def in_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(versions, "latest", lambda source: None)


@pytest.fixture
def answers(monkeypatch):
    def give(*lines):
        queue = list(lines)

        def reply(prompt=""):
            if not queue:
                raise AssertionError(f"unexpected question: {prompt}")
            return queue.pop(0)

        monkeypatch.setattr("builtins.input", reply)
        monkeypatch.setattr("getpass.getpass", reply)
        return queue

    return give


def scan(*args):
    return cli.main(["scan", *map(str, args), "--non-interactive", "--authorized", "--output", "out",
                     "--only", "misconfig,secrets,signing,techstack"])


def result():
    return json.loads(Path("out/report.json").read_text())


def test_scan_apk(apk):
    assert scan(apk) == 2
    data = result()
    assert data["target"]["type"] == "apk" and data["run"]["authorization_confirmed"]
    assert {f["id"] for f in data["findings"]} >= {"CHECK_DEBUGGABLE", "CHECK_EXPORTED"}
    assert sorted(p.name for p in Path("out").glob("report.*")) == ["report.html", "report.json", "report.md", "report.sarif"]
    assert stat.S_IMODE(os.stat("out").st_mode) == 0o700


def test_scan_ipa(ipa):
    assert scan(ipa) == 2 and result()["target"]["type"] == "ipa"


def test_clean_target_exits_zero(tmp_path):
    ipa = fixtures.make_ipa(tmp_path / "c.ipa", {"CFBundleIdentifier": "a.b"})
    assert scan(ipa) == 0


@pytest.mark.parametrize("args", [
    ["missing.apk"], ["--type", "ipa", "vuln.apk"], ["vuln.apk", "--skip", "nosuch"], ["vuln.apk", "--timeout", "0"],
    ["vuln.apk", "--phase-timeout", "jadx"], ["vuln.apk", "--phase-timeout", "nosuch=5"], ["vuln.apk", "--format", "docx"],
    ["vuln.apk", "--resume", "nowhere"], []])
def test_bad_input_exits_one_and_runs_nothing(apk, args, capsys):
    try:
        code = cli.main(["scan", *args, "--non-interactive", "--authorized", "--output", "out"])
    except SystemExit as exc:  # argparse
        code = exc.code
        assert code == 2 and "--timeout" in args
        return
    assert code == 1 and capsys.readouterr().err.startswith("[-] argus: ")
    assert not Path("out").exists()


def test_non_interactive_needs_authorization(apk, capsys):
    assert cli.main(["scan", str(apk), "--non-interactive"]) == 1
    assert "--authorized" in capsys.readouterr().err and not Path("argus-results").exists()


def test_skip_target_is_a_valid_run():
    assert cli.main(["scan", "--type", "skip", "--non-interactive", "--output", "out"]) == 0
    assert result()["target"]["type"] == "skipped_by_user"


def test_plain_file(tmp_path):
    (tmp_path / "s.txt").write_text(f"x\n{fixtures.AWS}\n")
    assert scan("s.txt", "--type", "file") == 2
    data = result()
    assert data["findings"][0]["location"] == "s.txt:2" and fixtures.AWS not in Path("out/report.md").read_text()


def test_no_redact(tmp_path):
    (tmp_path / "s.txt").write_text(fixtures.AWS)
    scan("s.txt", "--type", "file", "--no-redact")
    assert fixtures.AWS in Path("out/report.md").read_text()


def test_second_run_into_the_same_folder_replaces_the_report(apk):
    scan(apk)
    scan(apk)
    result()
    assert not list(Path("out").glob("*.tmp"))


# -- wizard -------------------------------------------------------------------------------------------


def test_wizard_whole_run(apk, answers):
    left = answers("banana", "apk", "/nope.apk", f"'{apk}'", "maybe", "yes", "no", "no", "2 bogus", "", "abc", "120", "", "json")
    assert cli.main(["scan"]) == 2
    assert left == []
    data = json.loads(next(Path("argus-results").glob("*/report.json")).read_text())
    status = {p["id"]: p["status"] for p in data["phases"]}
    assert status["secrets"] == "DISABLED" and status["misconfig"] == "SUCCESS"
    assert not list(Path("argus-results").glob("*/report.html"))


def test_wizard_declined_authorization_writes_nothing(apk, answers):
    answers("apk", str(apk), "no")
    assert cli.main(["scan"]) == 1
    assert not Path("argus-results").exists()


def test_wizard_skip(answers):
    answers("skip")
    assert cli.main(["scan"]) == 0


def test_wizard_does_not_ask_what_flags_answered(apk, answers):
    left = answers("yes", "no")
    code = cli.main(["scan", str(apk), "--offline", "--skip", "secrets", "--timeout", "60", "--format", "json"])
    assert code == 2 and left == []


def test_closed_input_is_a_clear_error(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda *_: (_ for _ in ()).throw(EOFError()))
    assert cli.main(["scan"]) == 1 and "--non-interactive" in capsys.readouterr().err


class Net(Tool):
    id = api_key = "virustotal"
    name = "VT"
    network = True


class Slow(Tool):
    id = "ghidra"
    name = "Ghidra"
    opt_in = True


def test_network_questions(answers, apk):
    target = cli.archive.inspect(apk)
    config = RunConfig()
    answers("yes", "no", "my-key")
    assert wizard.ask_network(target, [Net()], config) == {"virustotal": "my-key"}
    assert not config.offline and not config.allow_upload
    answers()  # no network tools: nothing is asked
    assert wizard.ask_network(target, [Slow()], RunConfig()) == {}


def test_advanced_phase_can_be_switched_on(answers, apk):
    config = RunConfig()
    answers("ghidra", "")
    wizard.ask_phases(cli.archive.inspect(apk), [Slow()], config)
    assert config.enabled == {"ghidra"} and not config.disabled


# -- settings -----------------------------------------------------------------------------------------


def test_saved_choices_are_used_next_time(apk):
    cli.main(["scan", str(apk), "--non-interactive", "--authorized", "--skip", "secrets", "--format", "json",
              "--save-config", "--output", "one"])
    assert stat.S_IMODE(settings.config_path().stat().st_mode) == 0o600
    cli.main(["scan", str(apk), "--non-interactive", "--authorized", "--output", "two"])
    data = json.loads(Path("two/report.json").read_text())
    assert {p["id"]: p["status"] for p in data["phases"]}["secrets"] == "DISABLED"
    assert not Path("two/report.html").exists()
    cli.main(["scan", str(apk), "--non-interactive", "--authorized", "--output", "three", "--enable", "secrets"])
    data = json.loads(Path("three/report.json").read_text())
    assert {p["id"]: p["status"] for p in data["phases"]}["secrets"] == "SUCCESS"


def test_environment_key_wins(monkeypatch):
    monkeypatch.setenv("ARGUS_VIRUSTOTAL_API_KEY", "env")
    assert settings.api_keys({"api_keys": {"virustotal": "file", "koodous": "k"}}) == {"virustotal": "env", "koodous": "k"}


@pytest.mark.parametrize("text", ["- a list", "nosuch: 1", "timeout: soon", "a: [", "disabled: secrets"])
def test_bad_config_is_a_clear_error(text, capsys):
    settings.config_path().write_text(text)
    assert cli.main(["phases"]) == 1
    assert "config.yaml" in capsys.readouterr().err


# -- versions and devices -----------------------------------------------------------------------------


class Py(Tool):
    id = "py"
    name = "Python"
    binaries = ("python3",)
    latest = "pypi:x"


def test_version_check(monkeypatch):
    monkeypatch.setattr(versions, "latest", lambda s: "v99.1")
    info = versions.check([Py()])[0]
    assert info.outdated is True and info.latest == "99.1"
    assert versions.check([Py()], online=False)[0].outdated is None


def test_version_check_without_network(monkeypatch):
    def down(*_a, **_k):
        raise OSError("no network")

    monkeypatch.undo()
    monkeypatch.setattr(versions, "_open", down)
    monkeypatch.setattr(versions.subprocess, "run", down)
    assert versions.latest("pypi:x") is None and versions.latest("github:a/b") is None


@pytest.mark.parametrize(("tags", "best"), [
    (["v3.1.99", "v3.1.763"], "v3.1.763"),
    (["1.9", "1.10", "2.0-rc1"], "1.10"), (["Ghidra_12.1_build", "Ghidra_12.2_build"], "Ghidra_12.2_build")])
def test_newest_tag(tags, best):
    assert versions.newest_tag(tags) == best


def test_old_date_style_tags_are_not_taken_for_the_latest(monkeypatch):
    def refused(*_a, **_k):
        raise OSError("refused")

    listing = "".join(f"x\trefs/tags/{t}\n" for t in ("v20.08.91", "v3.1.99", "v3.1.763"))
    monkeypatch.setattr(versions, "_open", refused)
    monkeypatch.setattr(versions.subprocess, "run", lambda *_a, **_k: subprocess.CompletedProcess([], 0, listing))
    assert versions.github_latest("blacktop/ipsw@v3.") == "v3.1.763"


def test_version_order():
    assert versions.key("v1.5.10") > versions.key("1.5.9") and versions.key("2.0") == versions.key("2")


@pytest.mark.parametrize(("listing", "shell", "ok", "words"), [
    ("", {}, False, "no Android device is connected"),
    ("A\tunauthorized\n", {}, False, "A is unauthorized"),
    ("A\tdevice\nB\tdevice\n", {}, False, "several devices"),
    ("A\tdevice\n", {"id": "uid=2000(shell)"}, False, "neither rooted nor an emulator"),
    ("A\tdevice\n", {"su": "uid=0(root)"}, True, "rooted"),
    ("A\tdevice\n", {"ro.kernel.qemu": "1"}, True, "emulator")])
def test_android_gate(monkeypatch, listing, shell, ok, words):
    def quick(argv, *_):
        if argv[1:] == ["devices"]:
            return "List of devices attached\n" + listing
        return next((v for k, v in shell.items() if k in argv), "")

    monkeypatch.setattr(devices.proc, "which", lambda *_: "/usr/bin/adb")
    monkeypatch.setattr(devices.proc, "quick", quick)
    serial, note = devices.android()
    assert (serial == "A") is ok and words in note


# -- a real process -----------------------------------------------------------------------------------


def test_ctrl_c_writes_a_partial_report_that_can_be_resumed(tmp_path, apk):
    """Interrupt a real run in the middle of a phase, then finish it."""
    script = tmp_path / "slow.py"
    script.write_text(
        "import sys, time\nfrom argus_mobile import cli, checks\n"
        "real = checks.Secrets.run\n"
        "def slow(self, *a):\n    print('IN PHASE', flush=True); time.sleep(30)\n"
        "checks.Secrets.run = slow\nraise SystemExit(cli.main(sys.argv[1:]))\n")
    env = {**os.environ, "PYTHONPATH": str(Path(cli.__file__).parents[1])}
    base = ["scan", str(apk), "--non-interactive", "--authorized", "--only", "misconfig,secrets,signing"]
    child = subprocess.Popen([sys.executable, str(script), *base, "--output", "out"], env=env, text=True,
                             stdout=subprocess.PIPE)
    for line in child.stdout:
        if "IN PHASE" in line:
            break
    time.sleep(0.2)
    child.send_signal(signal.SIGINT)
    rest = child.communicate(timeout=20)[0]
    assert child.returncode == 130 and "--resume" in rest
    data = result()
    assert data["run"]["interrupted"]
    assert {p["id"]: p["status"] for p in data["phases"]}["secrets"] == "SKIPPED"
    assert cli.main([*base, "--resume", "out"]) == 2
    data = result()
    assert not data["run"]["interrupted"]
    assert {p["status"] for p in data["phases"] if p["id"] in ("misconfig", "secrets", "signing")} == {"SUCCESS"}
