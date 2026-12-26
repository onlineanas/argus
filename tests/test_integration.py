"""Real tools against a real app. Slow, so it runs only when asked for:

    ARGUS_SAMPLE_APK=InsecureBankv2.apk ARGUS_SAMPLE_IPA=UnCrackable-L1.ipa pytest -m slow

Tools that are not installed are skipped. Nothing here contacts an outside service or a device.
"""

import json
import os
from pathlib import Path

import pytest

from argus_mobile.cli import main

pytestmark = pytest.mark.slow
REAL_HOME = os.environ.get("ARGUS_HOME", str(Path.home() / ".local/share/argus"))
APK_TOOLS = ["apktool", "jadx", "apksigner", "apkid", "radare2", "quark", "mobsfscan", "trufflehog", "apkhunt",
             "stacoan", "ohmyg0sh", "androbugs"]
IPA_TOOLS = ["ipsw", "rcodesign", "radare2", "trufflehog"]


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    """Scan each sample once and hand every test its phase of the report."""
    reports = {}

    def phase(variable, tools, tool):
        sample = os.environ.get(variable)
        if not sample:
            pytest.skip(f"set {variable} to a sample app")
        if variable not in reports:
            out = tmp_path_factory.mktemp("scan") / "run"
            with pytest.MonkeyPatch.context() as patch:
                patch.setenv("ARGUS_HOME", REAL_HOME)
                code = main(["scan", sample, "--authorized", "--non-interactive", "--offline", "--output", str(out),
                             "--only", ",".join(tools)])
            assert code in (0, 2)
            reports[variable] = {p["id"]: p for p in json.loads((out / "report.json").read_text())["phases"]}
        result = reports[variable][tool]
        if result["code"] in ("SKIPPED_TOOL_MISSING", "SKIPPED_NOT_APPLICABLE"):
            pytest.skip(result["reason"])
        return result

    return phase


@pytest.mark.parametrize("tool", APK_TOOLS)
def test_apk(tool, scan):
    phase = scan("ARGUS_SAMPLE_APK", APK_TOOLS, tool)
    assert phase["status"] == "SUCCESS", phase["reason"]
    assert phase["findings_count"] or phase["facts"] or phase["artifacts"]


@pytest.mark.parametrize("tool", IPA_TOOLS)
def test_ipa(tool, scan):
    phase = scan("ARGUS_SAMPLE_IPA", IPA_TOOLS, tool)
    assert phase["status"] == "SUCCESS", phase["reason"]
