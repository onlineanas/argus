from pathlib import Path

import fixtures
import pytest


@pytest.fixture(autouse=True)
def isolated(tmp_path_factory, monkeypatch):
    """No test may read the developer's config, keys or installed tools."""
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("ARGUS_CONFIG", str(home / "config.yaml"))
    monkeypatch.setenv("ARGUS_HOME", str(home / "tools"))
    for name in ("MOBSF", "VIRUSTOTAL", "KOODOUS", "PITHUS", "APPSWEEP"):
        monkeypatch.delenv(f"ARGUS_{name}_API_KEY", raising=False)


@pytest.fixture
def apk(tmp_path: Path) -> Path:
    return fixtures.make_apk(tmp_path / "vuln.apk")


@pytest.fixture
def ipa(tmp_path: Path) -> Path:
    return fixtures.make_ipa(tmp_path / "vuln.ipa", provision=fixtures.profile(True))
