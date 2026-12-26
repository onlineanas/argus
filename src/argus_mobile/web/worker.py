"""Run one scan in a process of its own: ``python -m argus_mobile.web.worker FOLDER``.

A separate process gives the scan the same engine, time limits and clean stop that the command line has, and a scan
that crashes cannot take the server with it.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import archive, cli, devices, proc, report, settings
from ..manager import PhaseManager, write_atomic
from ..model import RunConfig
from ..tools import registry
from ..tools.base import Tool


def config_for(options: dict[str, Any], saved: dict[str, Any], run_dir: Path) -> RunConfig:
    return RunConfig(
        run_dir=run_dir, authorized=options.get("authorized") is True, dynamic=bool(options.get("dynamic")),
        offline=not options.get("online"), allow_upload=bool(options.get("allow_upload")),
        api_keys=settings.api_keys(saved), disabled=set(options.get("disabled") or ()),
        enabled=set(options.get("enabled") or ()), timeout=options.get("timeout"),
        phase_timeouts=dict(saved.get("phase_timeouts") or {}), redact=not options.get("show_secrets"),
        min_sdk=saved.get("min_sdk", 24), mobsf_url=saved.get("mobsf_url", "http://127.0.0.1:8000").rstrip("/"),
        options=dict(saved.get("options") or {}))


def might_run(tool: Tool, config: RunConfig) -> bool:
    """Whether the phase belongs in the live view. The others are off for a reason known before the scan starts."""
    return not (tool.id in config.disabled or (tool.opt_in and tool.id not in config.enabled)
                or (tool.kind == "dynamic" and not config.dynamic) or (tool.uses_network(config) and config.offline)
                or (tool.api_key and not config.api_keys.get(tool.api_key)) or not tool.is_installed())


def follow_parent() -> None:
    """Stop when the server is gone, however it went."""
    parent = os.getppid()

    def watch() -> None:
        while os.getppid() == parent:
            time.sleep(2)
        os.kill(os.getpid(), signal.SIGTERM)

    threading.Thread(target=watch, daemon=True).start()


def main(folder: Path) -> int:
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    follow_parent()
    proc.activate_tools_path()
    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    saved = settings.load()
    run_dir = folder / "run"
    run_dir.mkdir(exist_ok=True)
    config = config_for(meta["options"], saved, run_dir)
    tools = registry(saved.get("external_tools"))
    target = archive.inspect(next(folder.glob("app.*")))
    started = datetime.now(timezone.utc)
    if config.dynamic:
        devices.confirm(target.platform, config, meta["options"].get("device") or None)
    tools = [t for t in tools if target.platform in t.platforms]
    order = [{"id": t.id, "name": t.name} for t in tools if might_run(t, config)]

    def progress(event: str = "", tool=None, _result=None) -> None:
        if event == "step":  # the engine writes these to progress.json
            return
        now = {"phase": tool.id, "since": time.time(), "limit": config.timeout_for(tool.id, tool.timeout)} if event == "start" else {}
        write_atomic(run_dir / "track.json", json.dumps({**now, "order": order}))

    progress()
    manager = PhaseManager(tools, target, config, progress)
    if manager.state_file.exists():
        manager.load()
    interrupted = False
    try:
        results = manager.run()
        cli.add_versions(results, tools, online=False)
    except KeyboardInterrupt:
        interrupted, results = True, manager.results()
    interrupted = interrupted or manager.interrupted
    data = report.build(target, config, results, started, {t.id: t for t in tools}, interrupted)
    report.write(data, run_dir, list(settings.FORMATS))
    return cli.EXIT_INTERRUPTED if interrupted else cli.EXIT_OK


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
