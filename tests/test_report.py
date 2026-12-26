import json
from datetime import datetime, timezone

import pytest

from argus_mobile import archive, report, report_html
from argus_mobile.model import Finding, PhaseResult, RunConfig, Status

HOSTILE = "<script>alert(1)</script> | `x` \x1b[31m [a](javascript:1)"


@pytest.fixture
def data(tmp_path, apk):
    phases = [
        PhaseResult("ok", "Ok", findings=[Finding("X1", HOSTILE, "low", "ok", evidence=HOSTILE, location="a b.xml:3"),
                                          Finding("X2", "Crit", "critical", "ok", masvs="MASVS-CODE-1")],
                    version="1.0", outdated=True, artifacts={"out": "/tmp/out"}),
        PhaseResult("quiet", "Quiet"),
        PhaseResult("late", "Late", Status.TIMEOUT, 5.0, "stopped after 5s (limit 5s)"),
        PhaseResult("gone", "Gone", Status.SKIPPED, reason="not installed", code="SKIPPED_TOOL_MISSING"),
        PhaseResult("off", "Off", Status.DISABLED, reason="turned off by the user"),
    ]
    config = RunConfig(run_dir=tmp_path, authorized=True)
    return report.build(archive.inspect(apk), config, phases, datetime.now(timezone.utc))


def test_every_phase_once_with_a_reason_in_every_format(data, tmp_path):
    paths = {p.suffix: p.read_text() for p in report.write(data, tmp_path, ["md", "html", "json", "sarif"])}
    for name, reason in (("Late", "limit 5s"), ("Gone", "not installed"), ("Off", "turned off"), ("Quiet", "no findings")):
        rows = [ln for ln in paths[".md"].splitlines() if ln.startswith(f"| {name} |")]
        assert len(rows) == 1 and reason in rows[0]
        assert paths[".html"].count(f"<td>{name}</td>") == 1
    parsed = json.loads(paths[".json"])
    assert [p["id"] for p in parsed["phases"]] == ["ok", "quiet", "late", "gone", "off"]
    assert parsed["summary"] == {"critical": 1, "high": 0, "medium": 0, "low": 1, "info": 0}
    assert parsed["findings"][0]["severity"] == "critical"


def test_hostile_text_is_inert(data):
    page, text = report_html.render(data), report.markdown(data)
    assert "<script>alert" not in page and "&lt;script&gt;alert" in page
    assert "\x1b" not in text and "\\<script\\>" in text and "\\[a\\](javascript" in text


def test_sarif_shape(data):
    out = report.sarif(data)
    assert out["version"] == "2.1.0"
    run = out["runs"][0]
    assert {r["ruleId"] for r in run["results"]} <= {r["id"] for r in run["tool"]["driver"]["rules"]}
    low = next(r for r in run["results"] if r["level"] == "note")
    where = low["locations"][0]["physicalLocation"]
    assert where == {"artifactLocation": {"uri": "a%20b.xml"}, "region": {"startLine": 3}}


def test_only_markdown_when_nothing_else_is_wanted(data, tmp_path):
    assert [p.name for p in report.write(data, tmp_path / ".", ["md"])] == ["report.md"]


@pytest.mark.parametrize(("severity", "fail_on", "code"), [
    ("critical", "high", 2), ("high", "high", 2), ("medium", "high", 0), ("info", "high", 0),
    ("medium", "medium", 2), ("critical", "none", 0)])
def test_exit_codes(severity, fail_on, code):
    summary = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0) | {severity: 1}
    assert report.exit_code({"summary": summary}, fail_on) == code


def test_no_target(tmp_path):
    data = report.build(None, RunConfig(run_dir=tmp_path), [], datetime.now(timezone.utc))
    assert "No target was analyzed" in report.markdown(data)
    assert data["target"]["type"] == "skipped_by_user" and "No target" in report_html.render(data)
