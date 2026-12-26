"""Run one APKHunt 2.x scan without its web server.

usage: python apkhunt_driver.py APKHUNT_DIR APK OUT_JSON

APKHunt 2 replaced its command line with a local web app. This calls the same scan job the app
queues after an upload. It runs in APKHunt's own environment, as a separate process.
"""

import json
import os
import shutil
import socket
import sys
import time
import uuid
from pathlib import Path


def main() -> int:
    source, apk, out = (Path(p).resolve() for p in sys.argv[1:4])
    if os.environ.get("ARGUS_OFFLINE") == "1":
        # APKHunt looks dependencies up at osv.dev. Without consent that request must not leave.
        def refuse(*_args, **_kwargs):
            raise OSError("network access is off for this run")

        socket.getaddrinfo = refuse
    sys.path.insert(0, str(source))
    os.chdir(source)
    import app as apkhunt

    scan_id = str(uuid.uuid4())
    for key in ("UPLOAD_FOLDER", "DECOMPILED_FOLDER", "GENERATED_REPORTS_DIR"):
        folder = out.parent / key.lower()
        folder.mkdir(parents=True, exist_ok=True)
        apkhunt.app.config[key] = str(folder)
    upload = Path(apkhunt.app.config["UPLOAD_FOLDER"]) / f"{scan_id}_target.apk"
    shutil.copyfile(apk, upload)
    apkhunt.running_scans[scan_id] = {
        "scan_id": scan_id, "filename": "target.apk", "sha256": "", "status": "queued", "stage": "queued",
        "steps_completed": 0, "total_steps": 4, "message": "", "submitted_at": time.time(),
    }
    apkhunt._run_scan_job(scan_id, "target.apk", str(upload))
    job = apkhunt.running_scans[scan_id]
    if job["status"] != "completed":
        print(job.get("error") or job.get("message"))
        return 1
    reports = list(Path(apkhunt.app.config["GENERATED_REPORTS_DIR"]).glob(f"*{scan_id}.json"))
    out.write_text(json.dumps({"findings": json.loads(reports[0].read_text())["findings"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
