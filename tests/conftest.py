import os
import sys
from pathlib import Path

import fixtures
import pytest

from argus_mobile import archive
from argus_mobile.manager import PhaseManager
from argus_mobile.model import RunConfig


@pytest.fixture(autouse=True)
def isolated(tmp_path_factory, monkeypatch):
    """No test may read the developer's config, keys or installed tools."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("ARGUS_CONFIG", str(home / "config.yaml"))
    monkeypatch.setenv("ARGUS_HOME", str(home / "tools"))
    for name in ("MOBSF", "VIRUSTOTAL", "KOODOUS", "PITHUS", "APPSWEEP"):
        monkeypatch.delenv(f"ARGUS_{name}_API_KEY", raising=False)
    # Set on GitHub's machines, for example.
    for name in ("ANDROID_HOME", "ANDROID_SDK_ROOT", "GHIDRA_HOME", "IDA_HOME", "NO_COLOR"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def apk(tmp_path: Path) -> Path:
    return fixtures.make_apk(tmp_path / "vuln.apk")


@pytest.fixture
def ipa(tmp_path: Path) -> Path:
    return fixtures.make_ipa(tmp_path / "vuln.ipa", provision=fixtures.profile(True))


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """Create a fake tool. ``body`` is Python with ``args`` holding the command line."""
    folder = Path(os.environ["ARGUS_HOME"]) / "bin"
    folder.mkdir(parents=True)
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}/usr/bin{os.pathsep}/bin")

    def make(name, body):
        path = folder / name
        path.write_text(f"#!{sys.executable}\nimport json, os, sys, pathlib\nargs = sys.argv[1:]\n{body}\n")
        path.chmod(0o755)

    return make


@pytest.fixture
def run(tmp_path):
    def go(tool, target, **config):
        config = RunConfig(run_dir=tmp_path / "run", authorized=True, **config)
        config.run_dir.mkdir(exist_ok=True)
        return PhaseManager([tool()], archive.inspect(target), config).run()[0]

    return go
