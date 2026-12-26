"""Looking for updates, and coping with missing or broken dependencies."""

import json
import sys
import tarfile
import threading
import time
from pathlib import Path

import pytest

from argus_mobile import cli, doctor, hints, installer, mobsf_server, proc, settings, ui, updates, versions
from argus_mobile.console import Console
from argus_mobile.model import ToolError


@pytest.fixture
def world(monkeypatch, fake):
    """apktool 3.0.0 is installed; the servers know 3.0.1 and MobSF 4.7.2."""
    fake("apktool", "print('3.0.0')")
    state = Path(installer._state_file())
    state.write_text(json.dumps({"apktool": "3.0.0", "mobsf": "4.7.1"}))
    answers = {"github:iBotPeaches/Apktool": "v3.0.1", "github:MobSF/Mobile-Security-Framework-MobSF": "v4.7.2"}
    monkeypatch.setattr(versions, "latest", lambda source: answers.get(source))
    return answers


def outdated(status):
    return {c.id: (c.installed, c.latest) for c in status.outdated}


def test_status_covers_mobsf_and_argus(world):
    found = updates.status(refresh=True)
    assert outdated(found) == {"apktool": ("3.0.0", "3.0.1"), "mobsf": ("4.7.1", "4.7.2")}
    by_id = {c.id: c for c in found.components}
    assert by_id["argus"].installed == cli.__version__ and by_id["argus"].outdated is None
    assert by_id["jadx"].installed is None and by_id["apktool"].update == "argus install --update apktool"
    assert by_id["objection"].update == "argus install --update frida"


def test_reading_the_cache_never_uses_the_network(world, monkeypatch):
    assert updates.status().checked_at is None
    first = updates.status(refresh=True)
    monkeypatch.setattr(versions, "latest", lambda source: pytest.fail("asked the network"))
    again = updates.status()
    assert outdated(again) == outdated(first) and again.checked_at == first.checked_at


def test_cache_notices_an_installed_update(world):
    updates.status(refresh=True)
    installer.record("mobsf", "4.7.2")
    assert "mobsf" not in outdated(updates.status())


def test_no_network_keeps_the_earlier_answer(world, monkeypatch):
    first = updates.status(refresh=True)
    monkeypatch.setattr(versions, "latest", lambda source: None)
    second = updates.status(refresh=True)
    assert outdated(second) == outdated(first) and second.checked_at == first.checked_at


@pytest.mark.parametrize("text", ["", "[]", "{", '{"installed": 3, "latest": [], "stamp": 1}'])
def test_damaged_cache_is_ignored(world, text):
    updates._cache_file().write_text(text)
    assert updates.status().outdated == []


def test_many_threads(world):
    threads = [threading.Thread(target=updates.status, args=(i % 2 == 0,)) for i in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert "mobsf" in outdated(updates.status())


@pytest.fixture
def tty(monkeypatch):
    monkeypatch.setattr(ui, "at_terminal", lambda: True)


@pytest.fixture
def installs(monkeypatch):
    calls = []
    monkeypatch.setattr(installer, "install", lambda names, update=False, **_k: calls.append((names, update)) or {})
    return calls


def launch(monkeypatch, capsys, *answers):
    queue = [*answers, "exit"]
    monkeypatch.setattr("builtins.input", lambda prompt: queue.pop(0))
    Console().start(quiet=True)
    assert not queue
    return capsys.readouterr().out


def test_launch_asks_once_for_each_set_of_releases(world, tty, installs, monkeypatch, capsys):
    assert "2 updates available" in launch(monkeypatch, capsys, "no")
    out = launch(monkeypatch, capsys)  # no question this time
    assert "2 updates available" in out and "argus update" in out and installs == []
    world["github:iBotPeaches/Apktool"] = "v3.0.2"
    launch(monkeypatch, capsys, "yes")
    assert installs == [(["apktool", "mobsf"], True)]


def test_launch_can_update_without_asking_or_not_look_at_all(world, tty, installs, monkeypatch, capsys):
    settings.save({"updates": "auto"})
    launch(monkeypatch, capsys)
    assert installs == [(["apktool", "mobsf"], True)]
    settings.save({"updates": "never"})
    monkeypatch.setattr(versions, "latest", lambda source: pytest.fail("asked the network"))
    assert "update" not in launch(monkeypatch, capsys)


def test_a_slow_server_does_not_hold_up_the_console(world, tty, monkeypatch, capsys):
    monkeypatch.setattr(cli, "UPDATE_WAIT", 0.1)
    monkeypatch.setattr(versions, "latest", lambda source: time.sleep(1.5) or "v9.0")
    start = time.monotonic()
    queue = ["version", "exit"]
    monkeypatch.setattr("builtins.input", lambda prompt: queue.pop(0))
    con = Console()
    con.start(quiet=True)
    assert time.monotonic() - start < 1.4
    con.check._thread.join()


def test_scripts_never_look_for_updates(world, apk, monkeypatch, tmp_path):
    monkeypatch.setattr(updates, "Check", lambda: pytest.fail("looked for updates"))
    cli.main(["scan", str(apk), "--authorized", "--non-interactive", "--only", "misconfig", "--output", str(tmp_path / "o")])


def test_update_command(world, installs, capsys, monkeypatch):
    assert cli.main(["update", "--check"]) == 2 and installs == []
    capsys.readouterr()
    assert cli.main(["update", "--json"]) == 2
    assert {c["id"] for c in json.loads(capsys.readouterr().out)["outdated"]} == {"apktool", "mobsf"}
    assert cli.main(["update", "mobsf", "--yes"]) == 0 and installs == [(["mobsf"], True)]
    assert cli.main(["update", "nonsense"]) == 1
    monkeypatch.setattr(versions, "latest", lambda source: None)
    updates._cache_file().unlink()
    assert cli.main(["update"]) == 1 and "argus doctor" in capsys.readouterr().err


@pytest.mark.parametrize(("spec", "python", "ok"), [
    (">=3.10", (3, 10, 4), True), (">=3.12", (3, 10, 4), False), (">=3.8,<3.13", (3, 13, 0), False), ("<4", (3, 14, 0), True),
    ("!=3.11.*", (3, 11, 2), False), ("~=3.10", (3, 12, 1), True), ("==3.10.*", (3, 10, 9), True), (None, (3, 10), True), ("", (3, 10), True),
    (">3.10", (3, 10, 4), False), ("<=3.12", (3, 12, 5), True),
])
def test_python_requirements(spec, python, ok):
    assert versions.allows(spec, python) is ok


def test_a_release_for_another_python_is_no_update(monkeypatch):
    file = {"yanked": False}
    data = {"info": {"version": "12.0", "requires_python": ">=9.9"}, "releases": {
        "11.0.2": [{**file, "requires_python": ">=3.8"}], "11.1.0b1": [file], "11.0.3": [{"yanked": True}], "12.0": [{**file, "requires_python": ">=9.9"}]}}
    monkeypatch.setattr(versions, "_open", lambda url: (url, json.dumps(data).encode()))
    assert versions.pypi_latest("mitmproxy") == "11.0.2"


@pytest.mark.parametrize(("text", "shown"), [("v1.5.7", "1.5.7"), ("Ghidra_12.2_build", "12.2"), ("apple-codesign/0.29.0", "0.29.0")])
def test_plain_version(text, shown):
    assert versions.plain(text) == shown


# -- dependencies -------------------------------------------------------------------------------------

@pytest.mark.parametrize(("error", "words"), [
    ("The virtual environment was not created because ensurepip is not available.", "python3-venv"),
    ("error: externally-managed-environment", "argus install"),
    ("OSError: [Errno 28] No space left on device", "disk is full"),
    ("SSLError(SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED]", "SSL_CERT_FILE"),
    ("ERROR: Package 'x' requires a different Python: 3.14.0 not in '<3.13'", "supports Python"),
    ("fatal error: Python.h: No such file or directory", "build-essential"),
    ("Temporary failure in name resolution", "network"),
    ("java.lang.UnsupportedClassVersionError: x", "newer Java"),
    ("permission denied while trying to connect to the Docker daemon socket", "usermod"),
    ("OSError: cannot load library 'libpango-1.0-0'", "install script"),
    ("ModuleNotFoundError: No module named 'x'", "argus doctor --fix"),
    ("something nobody has seen", ""),
])
def test_known_errors_come_with_a_fix(error, words):
    found = hints.advice(error)
    assert (words in found) if words else found == ""


def test_a_crashing_tool_says_how_to_repair_it(tmp_path):
    with pytest.raises(ToolError, match="doctor --fix"):
        proc.run([sys.executable, "-c", "import nothing_like_this"], 20)
    broken = tmp_path / "tool"
    broken.write_text("#!/gone/python\n")
    broken.chmod(0o755)
    with pytest.raises(ToolError, match="doctor --fix"):
        proc.run([str(broken)], 20)


def test_another_python_is_tried_when_this_one_is_not_supported(monkeypatch):
    seen = []

    def run(*argv, **_kwargs):
        seen.append(str(argv[0]))
        if "install" in argv and seen.count("python-old") == 0:
            raise installer.InstallError(hints.with_advice("ERROR: No matching distribution found for tool"))
        return ""

    monkeypatch.setattr(installer, "run", run)
    monkeypatch.setattr(installer, "pythons", lambda: ["python-new", "python-old"])
    installer.venv("tool", "tool")
    assert "python-old" in seen


def test_no_other_python_reports_the_first_reason(monkeypatch):
    monkeypatch.setattr(installer, "run", lambda *a, **_k: (_ for _ in ()).throw(installer.InstallError("disk is full")) if "install" in a else "")
    monkeypatch.setattr(installer, "pythons", lambda: ["a", "b"])
    with pytest.raises(installer.InstallError, match="disk is full"):
        installer.venv("tool", "tool")


def test_doctor_finds_and_repairs_a_tool_whose_python_is_gone(fake, monkeypatch, capsys):
    fake("quark", "print('Quark 26.1')")
    venv = proc.tools_home() / "venvs" / "quark" / "bin"
    venv.mkdir(parents=True)
    (venv / "python").symlink_to("/gone/python3.12")
    installer.record("quark", "26.1")
    monkeypatch.setitem(installer.RECIPES, "quark", installer.Recipe("core", lambda: "26.2", "", "quark"))
    monkeypatch.setattr(doctor, "check_venv", lambda: doctor.Result("good", "Python environments", ""))
    assert cli.main(["doctor", "--offline"]) == 1
    out = capsys.readouterr().out
    assert "Quark-Engine" in out and "system upgrade" in out
    assert cli.main(["doctor", "--offline", "--fix"]) == 0
    assert installer.installed()["quark"] == "26.2" and not venv.exists()


def test_doctor_finds_a_tool_that_crashes(fake, monkeypatch):
    fake("jadx", "raise ImportError('libfoo')")
    result = doctor.check_tool(next(t for t in doctor.registry() if t.id == "jadx"))
    assert result.level == "bad" and "libfoo" in result.text and result.fix


def test_one_surprising_error_does_not_stop_the_other_tools(monkeypatch, fake):
    monkeypatch.setattr(installer, "RECIPES", {
        "a": installer.Recipe("core", lambda: 1 / 0), "b": installer.Recipe("core", lambda: "1.0")})
    assert list(installer.install([])) == ["a"] and installer.installed() == {"b": "1.0"}


@pytest.mark.parametrize("name,link,safe", [("../evil", "", False), ("a/link", "../../../etc/passwd", False), ("a/link", "/etc/passwd", False),
                                            ("node/bin/npm", "../lib/npm-cli.js", True)])
@pytest.mark.parametrize("version", [(3, 10, 12), sys.version_info])
def test_unsafe_archive_is_refused(tmp_path, monkeypatch, name, link, safe, version):
    path = tmp_path / "x.tar"
    with tarfile.open(path, "w") as tf:
        entry = tarfile.TarInfo(name)
        if link:
            entry.type, entry.linkname = tarfile.SYMTYPE, link
        tf.addfile(entry)
    monkeypatch.setattr(sys, "version_info", version)
    out = tmp_path / "out"
    out.mkdir()
    if safe:
        installer.unpack(path, out)
        assert (out / name).is_symlink()
    else:
        with pytest.raises((installer.InstallError, tarfile.TarError)):
            installer.unpack(path, out)
        assert not (out / name).is_symlink() and not (tmp_path / "evil").exists()



def test_argus_in_a_source_folder_is_not_replaced():
    assert "git pull" in installer.install(["argus"], update=True)["argus"]


def test_mobsf_moves_to_the_new_image(monkeypatch):
    calls = []

    def docker(*args, **_kwargs):
        calls.append(args[0])
        if args[0] == "ps":
            return "abc"
        if args[0] == "inspect":
            return "old" if "{{.Image}}" in args else '["MOBSF_DOMAIN_MALWARE_SCAN=0"]'
        return "new"

    settings.save({"mobsf_url": "http://127.0.0.1:8123"})
    monkeypatch.setattr(mobsf_server, "_docker", docker)
    monkeypatch.setattr(mobsf_server, "start", lambda port, online: calls.append((port, online)))
    assert mobsf_server.renew() and calls[-1] == (8123, False)
