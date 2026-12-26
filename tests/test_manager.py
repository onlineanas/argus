"""Phase engine: isolation, time limits, skip reasons, resume. Uses stub tools only."""

import signal
import sys
import threading
import time

import fixtures
import pytest

from argus_mobile import archive, proc
from argus_mobile.manager import AuthorizationRequired, PhaseManager
from argus_mobile.model import Finding, PhaseSkipped, RunConfig, Status
from argus_mobile.tools.base import Tool


def stub(id_, action=None, **attrs):
    def run(self, target, config, timeout):
        out = action(self, target, config, timeout) if action else None
        return out or self.result()

    return type(id_, (Tool,), {"id": id_, "name": id_, "platforms": ("android",), "run": run, **attrs})()


@pytest.fixture
def run(tmp_path, apk):
    def go(*tools, grace=1.0, **config):
        config = {"authorized": True, **config}
        manager = PhaseManager(tools, archive.inspect(apk), RunConfig(run_dir=tmp_path, **config), grace=grace)
        manager.run()
        return {r.id: r for r in manager.results()}

    return go


def test_nothing_runs_without_authorization(run, tmp_path):
    ran = []
    with pytest.raises(AuthorizationRequired):
        run(stub("a", lambda *_: ran.append(1)), authorized=False)
    assert not ran and not (tmp_path / "state.json").exists()


def test_subprocess_timeout_is_recorded_and_others_continue(run):
    sleepy = stub("sleepy", lambda s, t, c, limit: proc.run([sys.executable, "-c", "import time; time.sleep(60)"], limit))
    start = time.monotonic()
    out = run(sleepy, stub("after"), phase_timeouts={"sleepy": 1})
    assert time.monotonic() - start < 8
    assert out["sleepy"].status is Status.TIMEOUT and "limit 1s" in out["sleepy"].reason
    assert out["after"].status is Status.SUCCESS


def test_backstop_stops_a_tool_that_ignores_its_timeout(run):
    def stubborn(*_):
        while True:
            try:
                time.sleep(30)
            except Exception:  # the backstop must get past handlers like this one
                pass

    out = run(stub("stubborn", stubborn), stub("after"), timeout=1, grace=0.5)
    assert out["stubborn"].status is Status.TIMEOUT
    assert out["after"].status is Status.SUCCESS


def test_timeout_kills_grandchildren(run, tmp_path):
    marker = tmp_path / "alive"
    script = f"(trap '' TERM; sleep 4; touch '{marker}') & sleep 60"
    out = run(stub("wrapper", lambda s, t, c, limit: proc.run(["sh", "-c", script], limit)), timeout=1)
    assert out["wrapper"].status is Status.TIMEOUT
    time.sleep(3.5)
    assert not marker.exists()


@pytest.mark.parametrize("error", [ValueError("boom"), KeyError("boom"), RecursionError("boom"), MemoryError("boom")])
def test_exception_is_isolated(run, error):
    def fail(*_):
        raise error

    out = run(stub("bad", fail), stub("good"))
    assert out["bad"].status is Status.FAILED and "boom" in out["bad"].reason
    assert out["good"].status is Status.SUCCESS


def test_nonzero_exit_reports_the_last_line(run):
    argv = [sys.executable, "-c", "print('first'); print('disk on fire'); raise SystemExit(3)"]
    out = run(stub("exits", lambda s, t, c, limit: proc.run(argv, limit) and None))
    assert out["exits"].status is Status.FAILED
    assert "code 3" in out["exits"].reason and "disk on fire" in out["exits"].reason


@pytest.mark.parametrize(
    ("attrs", "config", "status", "code", "words"),
    [
        ({"platforms": ("ios",)}, {}, Status.SKIPPED, "SKIPPED_PLATFORM_MISMATCH", "supports ios; the target is android"),
        ({"kind": "dynamic"}, {}, Status.SKIPPED, "SKIPPED_NO_DEVICE", "dynamic analysis was not enabled"),
        ({"kind": "dynamic"}, {"dynamic": True}, Status.SKIPPED, "SKIPPED_NO_DEVICE", "device was confirmed"),
        ({"network": True}, {"offline": True}, Status.SKIPPED, "SKIPPED_OFFLINE", "offline"),
        ({"network": True, "api_key": "vt"}, {"offline": False}, Status.SKIPPED, "SKIPPED_NO_API_KEY", "no API key"),
        ({"binaries": ("no-such-binary",), "hint": "apt install it"}, {}, Status.SKIPPED, "SKIPPED_TOOL_MISSING", "apt install it"),
        ({"opt_in": True}, {}, Status.SKIPPED, "SKIPPED_NOT_OPTED_IN", "--enable t"),
        ({}, {"disabled": {"t"}}, Status.DISABLED, "SKIPPED_USER", "turned off by the user"),
        ({}, {"only": {"other"}}, Status.DISABLED, "SKIPPED_USER", "--only"),
    ],
)
def test_skip_reasons(run, attrs, config, status, code, words):
    ran = []
    result = run(stub("t", lambda *_: ran.append(1), **attrs), **config)["t"]
    assert (result.status, result.code) == (status, code)
    assert words in result.reason
    assert not ran and result.duration_s == 0


def test_only_the_service_with_a_key_runs(run):
    tools = [stub("vt", network=True, api_key="vt"), stub("koodous", network=True, api_key="koodous")]
    out = run(*tools, offline=False, api_keys={"vt": "k"})
    assert out["vt"].status is Status.SUCCESS and out["koodous"].code == "SKIPPED_NO_API_KEY"


def test_opt_in_phase_runs_when_enabled(run):
    assert run(stub("t", opt_in=True), enabled={"t"})["t"].status is Status.SUCCESS


def test_tool_can_skip_itself(run):
    def nothing(*_):
        raise PhaseSkipped("no native libraries")

    out = run(stub("t", nothing))["t"]
    assert (out.status, out.reason, out.code) == (Status.SKIPPED, "no native libraries", "SKIPPED_NOT_APPLICABLE")


def test_artifacts_reach_later_phases(run):
    seen = {}
    first = stub("first", lambda s, *_: s.result(artifacts={"sources": "/x"}))
    run(first, stub("second", lambda s, t, c, _: seen.update(c.artifacts)))
    assert seen == {"sources": "/x"}


def test_api_key_never_reaches_a_reason(run):
    def leak(*_):
        raise RuntimeError("GET /?key=supersecretkey failed")

    out = run(stub("t", leak), api_keys={"vt": "supersecretkey"})["t"]
    assert "supersecretkey" not in out.reason


def test_later_tools_cannot_repeat_a_redacted_secret(run, tmp_path):
    secret = stub("s", lambda s, *_: s.result(findings=[Finding("a", "A", "high", evidence="TOPSECRETVALUE99", secret=True)]))
    echo = stub("e", lambda s, *_: s.result(findings=[Finding("b", "B", "low", evidence="x = 'TOPSECRETVALUE99'")]))
    out = run(secret, echo)
    assert "TOPSECRETVALUE99" not in out["s"].findings[0].evidence + out["e"].findings[0].evidence
    assert "TOPSECRETVALUE99" not in (tmp_path / "state.json").read_text()


def test_no_redact_keeps_the_value(run):
    tool = stub("s", lambda s, *_: s.result(findings=[Finding("a", "A", "high", evidence="TOPSECRETVALUE99", secret=True)]))
    assert run(tool, redact=False)["s"].findings[0].evidence == "TOPSECRETVALUE99"


def test_interrupt_then_resume(tmp_path, apk):
    calls = []

    def tools(interrupt):
        def middle(*_):
            calls.append("b")
            if interrupt:
                raise KeyboardInterrupt

        return [stub("a", lambda s, *_: calls.append("a") or s.result(artifacts={"k": "v"})), stub("b", middle),
                stub("c", lambda *_: calls.append("c"))]

    target = archive.inspect(apk)
    first = PhaseManager(tools(True), target, RunConfig(run_dir=tmp_path, authorized=True))
    out = first.run()
    assert first.interrupted and [r.code for r in out] == [None, "SKIPPED_INTERRUPTED", "SKIPPED_INTERRUPTED"]

    second = PhaseManager(tools(False), target, RunConfig(run_dir=tmp_path, authorized=True))
    assert second.load() == 1
    assert [r.status for r in second.run()] == [Status.SUCCESS] * 3
    assert calls == ["a", "b", "b", "c"]  # a was not repeated
    assert second.config.artifacts == {"k": "v"}


def test_resume_refuses_a_different_file(tmp_path, apk):
    config = RunConfig(run_dir=tmp_path, authorized=True)
    PhaseManager([stub("a")], archive.inspect(apk), config).run()
    other = archive.inspect(fixtures.make_apk(tmp_path / "other.apk", fixtures.CLEAN))
    with pytest.raises(ValueError, match="different file"):
        PhaseManager([stub("a")], other, config).load()


def test_works_outside_the_main_thread(run):
    out = {}
    thread = threading.Thread(target=lambda: out.update(run(stub("a"))))
    thread.start()
    thread.join()
    assert out["a"].status is Status.SUCCESS


def test_alarm_handler_is_restored(run):
    before = signal.getsignal(signal.SIGALRM)
    run(stub("a"))
    assert signal.getsignal(signal.SIGALRM) is before
