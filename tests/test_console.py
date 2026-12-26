"""The console, driven by typed lines."""

import json
from pathlib import Path

import pytest

from argus_mobile import cli, console, settings, versions
from argus_mobile.console import Console


@pytest.fixture(autouse=True)
def in_tmp(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(versions, "latest", lambda source: None)


@pytest.fixture
def con():
    return Console()


def do(con, capsys, *lines):
    capsys.readouterr()
    for line in lines:
        con.onecmd(line)
    return capsys.readouterr().out


def test_argus_alone_opens_the_console(monkeypatch, capsys):
    lines = iter(["version", "exit"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(lines))
    assert cli.main([]) == 0
    out = capsys.readouterr().out
    assert "phases" in out and "authorized to test" in out and f"argus {cli.__version__}" in out


def test_end_of_input_leaves(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt: (_ for _ in ()).throw(EOFError()))
    assert Console().start(quiet=True) == 0


def test_set_run_and_read_findings(con, apk, capsys):
    out = do(con, capsys, f"set target '{apk}'", "set authorized yes", "set ONLY misconfig,secrets", "set OUTPUT out",
             "set FORMATS json", "run")
    assert "TARGET =>" in out and "[+] android:" in out and "[+] SUCCESS" in out
    assert con.code == 2
    assert sorted(p.name for p in Path("out").glob("report.*")) == ["report.json", "report.md"]
    ran = {p["id"] for p in json.loads(Path("out/report.json").read_text())["phases"] if p["status"] == "SUCCESS"}
    assert ran == {"misconfig", "secrets"}
    out = do(con, capsys, "findings")
    assert "The app can be debugged" in out
    assert "medium" not in do(con, capsys, "findings high") and "misconfig" not in do(con, capsys, "findings secrets")
    assert "AndroidManifest.xml" in do(con, capsys, "findings 1")
    assert "[-]" in do(con, capsys, "findings 9999")
    assert "report.md" in do(con, capsys, "report")
    fresh = Console()
    assert "The app can be debugged" in do(fresh, capsys, "load out", "findings critical")


def test_run_asks_for_authorization_and_no_stops_it(con, apk, capsys, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    out = do(con, capsys, f"set TARGET {apk}", "run")
    assert "Nothing was run" in out and not Path("argus-results").exists()
    assert con.options["AUTHORIZED"].value == "no"


def test_run_needs_a_target(con, capsys):
    assert "TARGET is not set" in do(con, capsys, "run")
    assert "TARGET is not set" in do(con, capsys, "check")


def test_use_runs_one_phase(con, apk, capsys):
    out = do(con, capsys, f"set TARGET {apk}", "set AUTHORIZED yes", "set OUTPUT out", "use secrets", "run")
    assert con.prompt_text() == "argus tool(secrets) > "
    assert out.count("SUCCESS") == 1
    do(con, capsys, "back")
    assert con.prompt_text() == "argus > "


def test_use_brings_what_the_phase_reads(con):
    con.onecmd("use mobsfscan")
    assert con.namespace_and_settings()[0].only == ["jadx,mobsfscan"]


def test_search_gives_numbers_that_use_and_info_accept(con, capsys):
    out = do(con, capsys, "search platform:ios tier:advanced")
    assert "ghidra" in out and "appshark" not in out
    assert "Ghidra" in do(con, capsys, "use 1") and con.module.id == "ghidra"
    assert "Apache-2.0" in do(con, capsys, "info")
    assert "[-]" in do(con, capsys, "search colour:red")
    assert "Nothing matches" in do(con, capsys, "search zzzz")


def test_enable_and_disable(con, capsys):
    do(con, capsys, "enable ghidra appshark", "disable jadx, quark")
    assert con.options["ENABLE"].value == "ghidra,appshark" and con.options["SKIP"].value == "jadx,quark"
    do(con, capsys, "disable ghidra", "enable jadx")
    assert con.options["ENABLE"].value == "appshark" and con.options["SKIP"].value == "quark"


@pytest.mark.parametrize("line", [
    "set TARGET /nope.apk", "set TIMEOUT soon", "set TIMEOUT 0", "set ONLINE maybe", "set SKIP jadxx", "set COLOUR red",
    "set PHASE_TIMEOUT jadx", "set PHASE_TIMEOUT nope=5", "set FORMATS pdf", "set FAIL_ON bad", "use nothing", "use 99", "use",
    "info", "enable", "unset", "show stars", "load /nope", "findings", "report", "run now", "help nothing", "resource /nope",
    "frobnicate", "search 'open", "help do", "mobsf dance",
])
def test_mistakes_are_explained_and_the_console_goes_on(con, capsys, line, apk):
    if line == "run now":
        con.onecmd(f"set TARGET {apk}")
    before = {n: o.value for n, o in con.options.items()}
    capsys.readouterr()
    assert con.onecmd(line) is False
    said = capsys.readouterr()
    assert "[-]" in said.out or "invalid choice" in said.err
    assert before == {n: o.value for n, o in con.options.items()}


def test_near_misses_are_suggested(con, capsys):
    assert "Did you mean search?" in do(con, capsys, "serch jadx")
    assert "Did you mean jadx?" in do(con, capsys, "use jadxx")
    assert "Did you mean TARGET?" in do(con, capsys, "set TARGT x")


def test_keys_are_never_shown(con, capsys, monkeypatch):
    monkeypatch.setattr(console, "ask_secret", lambda question: "")
    out = do(con, capsys, "set VIRUSTOTAL_KEY s3cr3t-value", "get VIRUSTOTAL_KEY", "set VIRUSTOTAL_KEY", "show keys", "show options")
    assert "s3cr3t" not in out and "(set)" in out
    assert con.namespace_and_settings()[1]["api_keys"] == {"virustotal": "s3cr3t-value"}


def test_nothing_is_online_by_default(con):
    args, _saved = con.namespace_and_settings()
    assert args.offline and not args.online and not args.allow_upload and not args.dynamic and not args.authorized


def test_save_and_come_back(con, capsys, apk):
    do(con, capsys, f"set TARGET {apk}", "set AUTHORIZED yes", "set TIMEOUT 77", "set PHASE_TIMEOUT jadx=900", "disable quark",
       "set FORMATS html", "set KOODOUS_KEY abc", "set DYNAMIC_SECONDS 90", "save")
    saved = settings.load()
    assert "authorized" not in saved and saved["timeout"] == 77 and saved["phase_timeouts"] == {"jadx": 900}
    value = {n: o.value for n, o in Console().options.items()}
    assert (value["TARGET"], value["AUTHORIZED"], value["SKIP"], value["KOODOUS_KEY"]) == ("", "no", "quark", "abc")
    assert value["DYNAMIC_SECONDS"] == "90" and value["FORMATS"] == "md,html"


def test_a_choice_changed_in_the_console_beats_the_saved_one(capsys):
    settings.save({"dynamic": True, "offline": False, "timeout": 50, "disabled": ["jadx"]})
    con = Console()
    assert con.options["DYNAMIC"].value == con.options["ONLINE"].value == "yes"
    do(con, capsys, "set DYNAMIC no", "set ONLINE no", "unset TIMEOUT", "enable jadx")
    args, saved = con.namespace_and_settings()
    config = cli.config_from(args, saved, con.tools)
    assert not config.dynamic and config.offline and config.timeout is None and "jadx" not in config.disabled


def test_resource_file_and_execute(apk, capsys):
    Path("steps.rc").write_text(f"# a comment\nset TARGET {apk}\nset AUTHORIZED yes\nset ONLY misconfig\nset OUTPUT out\nrun\nexit\n")
    assert cli.main(["console", "-q", "-r", "steps.rc"]) == 2
    assert Path("out/report.md").exists()
    assert "comment" not in capsys.readouterr().out
    assert cli.main(["console", "-q", "-x", "version; exit"]) == 0
    assert cli.main(["console", "-r", "missing.rc"]) == 1


def test_an_empty_line_does_not_repeat_the_last_command(con, capsys):
    assert do(con, capsys, "version", "").count("argus") == 1


def test_every_command_and_option_is_explained(con, capsys):
    for name in con.names():
        assert getattr(con, f"do_{name}").__doc__, name
    out = do(con, capsys, "help", "help run", "?", "show options")
    assert "Ctrl+C" in out
    assert all(o.help for o in con.options.values())


def test_completion(con, apk):
    assert con.completenames("fin") == ["findings"]
    assert con.complete_set("tar", "set tar", 4, 7) == ["TARGET"]
    assert con.complete_set("y", "set ONLINE y", 11, 12) == ["yes"]
    assert con.complete_set(str(apk)[:-3], f"set TARGET {str(apk)[:-3]}", 11, 50) == [str(apk)]
    assert "ghidra" in con.complete_use("gh")


def test_findings_cannot_drive_the_terminal():
    assert "\033" not in console.clean("a\033[2Jb\x07")
