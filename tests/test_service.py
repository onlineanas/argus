"""The web version in the background, and the installer's options that change nothing."""

import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

pytest.importorskip("flask")

from argus_mobile import installer, versions
from argus_mobile.web import service

ROOT = Path(__file__).parent.parent


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def web(home: Path, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "ARGUS_HOME": str(home), "ARGUS_CONFIG": str(home / "config.yaml"), "NO_COLOR": "1"}
    return subprocess.run([sys.executable, "-m", "argus_mobile.web.launch", *args], capture_output=True, text=True, timeout=120, env=env)


def test_start_status_stop(tmp_path):
    port = str(free_port())
    begin = web(tmp_path, "start", "--port", port, "--no-update-check")
    try:
        assert begin.returncode == 0, begin.stdout + begin.stderr
        assert f"https://localhost:{port}" in begin.stdout and "Password:" in begin.stdout and "/signin/" in begin.stdout
        password = begin.stdout.split("Password:")[1].split()[0]
        assert password not in (tmp_path / "web" / "web.log").read_text()

        trust = ssl.create_default_context(cafile=str(tmp_path / "web" / "argus-web.crt"))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=trust))
        assert json.load(opener.open(f"https://localhost:{port}/api/session"))["signed_in"] is False

        assert web(tmp_path, "status").returncode == 0
        again = web(tmp_path, "start")  # says where it is instead of failing
        assert again.returncode == 0 and port in again.stdout and password not in again.stdout
    finally:
        end = web(tmp_path, "stop")
    assert "Stopped" in end.stdout
    assert web(tmp_path, "status").returncode == 3
    assert "not running" in web(tmp_path, "stop").stdout


def test_start_says_why_it_failed(tmp_path):
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        done = web(tmp_path, "start", "--port", str(taken.getsockname()[1]), "--no-update-check")
    assert done.returncode != 0
    assert "in use" in done.stdout + done.stderr
    assert "Password:" not in done.stdout


def test_a_crash_leaves_no_running_server(tmp_path):
    (tmp_path / "lock").touch()
    (tmp_path / "running.json").write_text('{"pid": 1, "urls": ["https://localhost:1"]}')
    assert service.running(tmp_path) is None


def test_unit_file(monkeypatch):
    monkeypatch.setenv("ARGUS_HOME", "/home/a b/50%")
    text = service.unit(["--host", "0.0.0.0", "--allow-host", "a$b"])
    assert 'Environment="ARGUS_HOME=/home/a b/50%%"' in text
    assert '"--host" "0.0.0.0" "--allow-host" "a$$b"' in text
    assert "ARGUS_WEB_TOKEN" not in text


def test_enable_without_systemd(tmp_path, monkeypatch):
    monkeypatch.setattr(service, "has_systemd", lambda: False)
    with pytest.raises(service.ServiceError, match="argus-web start"):
        service.enable(tmp_path, [])


# -- older systems ------------------------------------------------------------------------------------


@pytest.mark.parametrize("libc, radare", [((2, 39), ""), ((2, 35), ""), ((2, 31), "5.9.8"), ((2, 27), "5.7.8")])
def test_radare2_that_starts_on_this_system(monkeypatch, libc, radare):
    monkeypatch.setattr(installer, "glibc", lambda: libc)
    assert installer.old_radare2() == radare


def test_tags_without_git(monkeypatch):
    body = b"003f1111 refs/tags/v1.2.0\n003f2222 refs/tags/v1.10.0\n00423333 refs/tags/v1.10.0^{}\n003d4444 refs/heads/main\n"
    monkeypatch.setattr(versions, "_open", lambda *a: ("", body))
    assert versions.github_tags("a/b") == ["v1.2.0", "v1.10.0"]


def test_a_slow_install_says_that_it_goes_on(capsys):
    with installer.patience("quark", every=0.05):
        time.sleep(0.2)
    assert "still installing quark" in capsys.readouterr().out


# -- install.sh ---------------------------------------------------------------------------------------

needs_apt = pytest.mark.skipif(not shutil.which("apt-get"), reason="needs a Debian-based system")


def install(home: Path, *args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in ("ARGUS_HOME", "SUDO_USER")} | {"HOME": str(home), "NO_COLOR": "1"}
    return subprocess.run(["bash", str(ROOT / "install.sh"), *args], capture_output=True, text=True, timeout=120, env=env, stdin=subprocess.DEVNULL)


@needs_apt
@pytest.mark.parametrize("args", [(), ("--minimal",), ("--all",)])
def test_dry_run_changes_nothing(tmp_path, args):
    done = install(tmp_path, "--dry-run", *args)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "nothing was changed" in done.stdout
    assert not list(tmp_path.iterdir())


def test_unknown_option(tmp_path):
    done = install(tmp_path, "--nonsense")
    assert done.returncode == 1 and "Unknown option: --nonsense" in done.stderr


def test_uninstall_keeps_scans_and_other_programs(tmp_path):
    home = tmp_path / ".local/share/argus"
    for name in ("app", "opt", "web"):
        (home / name).mkdir(parents=True)
    (home / "install.log").touch()
    (home / "web" / "scan").touch()
    commands = tmp_path / ".local/bin"
    commands.mkdir()
    (commands / "argus-web").write_text(f"#!/bin/sh\nown={home}/app/bin/argus-web\n")
    (commands / "argus").write_text("#!/bin/sh\necho another program\n")
    done = install(tmp_path, "--uninstall")
    assert done.returncode == 0, done.stdout + done.stderr
    assert [p.name for p in home.iterdir()] == ["web"] and (home / "web" / "scan").exists()
    assert [p.name for p in commands.iterdir()] == ["argus"]


def test_uninstall_refuses_a_strange_folder(tmp_path):
    strange = tmp_path / ".local/share/argus"
    (strange / "app").mkdir(parents=True)
    assert install(tmp_path, "--uninstall").returncode == 1
    assert (strange / "app").exists()
