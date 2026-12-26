"""Load Frida scripts into one app and write what they report, one JSON object per line.

usage: python frida_driver.py JOB.json

Runs in the environment that has the frida module, as a separate process, so that a crash in
Frida's native code cannot take Argus down.
"""

import json
import sys
import threading
import time
from pathlib import Path

import frida


def bridge(name: str) -> str:
    """Frida 17 no longer builds Java and ObjC support into scripts; frida-tools carries it beside them."""
    try:
        import frida_tools
    except ImportError:
        return ""
    path = Path(frida_tools.__file__).parent / "bridges" / f"{name.lower()}.js"
    if not path.is_file():
        return ""
    return f"if (typeof {name} === 'undefined') {{ globalThis.{name} = (function () {{ {path.read_text(encoding='utf-8')}\nreturn bridge; }})(); }}\n"


def main() -> int:
    job = json.loads(Path(sys.argv[1]).read_text())
    device = frida.get_device(job["device"], timeout=10)
    gone = threading.Event()
    with open(job["out"], "w", encoding="utf-8") as out:
        lock = threading.Lock()

        def emit(event: dict) -> None:
            with lock:
                out.write(json.dumps(event) + "\n")
                out.flush()

        def on_message(message, _data) -> None:
            if message["type"] == "send":
                emit(message["payload"])
            else:
                emit({"kind": "script-error", "value": message.get("description", "")})

        source = f"const ARGUS = {json.dumps(job['options'])};\n" + bridge(job["bridge"])
        source += "\n".join(Path(p).read_text(encoding="utf-8") for p in job["scripts"])
        pid = device.spawn(job["app"])
        try:
            session = device.attach(pid)
            session.on("detached", lambda reason, *_: (emit({"kind": "detached", "value": reason}), gone.set()))
            script = session.create_script(source)
            script.on("message", on_message)
            script.load()
        finally:
            # An app left suspended would look frozen on the device.
            device.resume(pid)
        end = time.monotonic() + job["seconds"]
        while time.monotonic() < end and not gone.wait(0.5):
            pass
        if not gone.is_set():
            session.detach()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except frida.ServerNotRunningError:
        sys.exit("frida-server is not running on the device")
    except (frida.InvalidArgumentError, frida.ExecutableNotFoundError, frida.NotSupportedError, frida.ProtocolError,
            frida.ProcessNotFoundError, frida.TransportError, frida.PermissionDeniedError, frida.TimedOutError) as exc:
        sys.exit(f"Frida: {exc}")
