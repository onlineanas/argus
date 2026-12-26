"""The web application: a JSON API and the static pages that use it."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import tempfile
import threading
import zipfile
from datetime import timedelta
from pathlib import Path
from typing import Any

from flask import Flask, Response, abort, jsonify, redirect, request, send_file, session

from .. import __version__, archive, devices, installer, settings
from ..appinfo import image_type
from ..tools import registry
from . import files
from .auth import Account
from .components import Components, mobsf
from .jobs import Commands, Scans
from .store import ACTIVE, REPORTS, Scan, Store, read_json
from .worker import config_for

STATIC = Path(__file__).parent / "static"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
# A report is a page about a hostile file. Sandboxed, it cannot act as this site even if escaping ever failed.
REPORT_CSP = ("sandbox allow-scripts; default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; "
              "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
OPEN_PATHS = {"/", "/app.js", "/app.css", "/icon.svg", "/api/session", "/api/login"}
SPARE = 512 << 20  # free disk space to leave after an upload


class Problem(Exception):
    """Shown to the user as it is."""

    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.code = code


class App:
    """The parts that live as long as the server does."""

    def __init__(self, home: Path, max_upload: int = 1 << 30, parallel: int = 1, online: bool = True,
                 allowed_hosts: tuple[str, ...] = (), secure: bool = True):
        self.store = Store(home)
        self.account = Account(home / "account.yaml")
        self.scans = Scans(self.store, parallel)
        self.commands = Commands(home)
        self.components = Components(online, self.auto_update)
        self.max_upload, self.secure = max_upload, secure
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.settings_lock = threading.Lock()

    def auto_update(self) -> None:
        """For the setting "updates: auto". Leaves the tools alone while a scan may be using them."""
        if not any(s.status in ACTIVE for s in self.store.all()):
            self.commands.start("Updating tools", "", ["update", "--yes"], self.components.check)

    def close(self) -> None:
        self.components.closed.set()
        self.commands.close()
        self.scans.close()


def host_allowed(host: str, extra: set[str]) -> bool:
    """Refuse unknown names, so a web page cannot point its own domain at this server (DNS rebinding)."""
    name = host.rsplit(":", 1)[0] if re.search(r":\d+$", host) else host
    name = name.strip("[]").lower().rstrip(".")
    if name in extra or name == "localhost":
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def create(core: App) -> Flask:
    app = Flask("argus_mobile.web", static_folder=None)
    app.config.update(SESSION_COOKIE_NAME="argus_session", SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      SESSION_COOKIE_SECURE=core.secure, PERMANENT_SESSION_LIFETIME=timedelta(hours=12))
    app.secret_key = core.account.key

    # -- every request ----------------------------------------------------------------------------

    @app.before_request
    def guard():
        if not host_allowed(request.host, core.allowed_hosts):
            raise Problem(f"This server does not answer to the name {request.host!r}. Add it with --allow-host.", 421)
        path = request.path
        if path not in OPEN_PATHS and not path.startswith("/signin/") and not session.get("in"):
            raise Problem("Please sign in.", 401)
        # Browsers let other sites send plain requests, but not ones with a header of their own.
        if request.method not in ("GET", "HEAD") and request.headers.get("X-Argus") != "1":
            raise Problem("This request did not come from the Argus page.", 403)

    @app.after_request
    def headers(reply: Response) -> Response:
        reply.headers.setdefault("Content-Security-Policy", CSP)
        reply.headers["X-Content-Type-Options"] = "nosniff"
        reply.headers["Referrer-Policy"] = "no-referrer"
        reply.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        reply.headers.setdefault("Cache-Control", "no-store")
        return reply

    @app.errorhandler(Problem)
    def problem(exc: Problem):
        return jsonify(error=str(exc)), exc.code

    @app.errorhandler(settings.ConfigError)
    def broken_settings(exc):
        return jsonify(error=f"The settings file needs fixing: {exc}"), 500

    @app.errorhandler(OSError)
    def disk(exc: OSError):
        app.logger.exception("I/O error")
        return jsonify(error=f"The server could not read or write a file: {exc.strerror or exc}"), 500

    for code, text in ((404, "Not found."), (405, "Not allowed."), (500, "Something went wrong. The server's terminal has details.")):
        app.register_error_handler(code, lambda _exc, text=text, code=code: (jsonify(error=text), code))

    def body() -> dict[str, Any]:
        value = request.get_json(silent=True)
        if not isinstance(value, dict):
            raise Problem("The request is not valid JSON.")
        return value

    def find(scan_id: str) -> Scan:
        scan = core.store.get(scan_id)
        if scan is None:
            abort(404)
        return scan

    # -- pages ------------------------------------------------------------------------------------

    @app.get("/")
    def index():
        return send_file(STATIC / "index.html")

    @app.get("/<any('app.js', 'app.css', 'icon.svg'):name>")
    def static_file(name: str):
        reply = send_file(STATIC / name)
        reply.headers["Cache-Control"] = "no-cache"
        return reply

    # -- signing in -------------------------------------------------------------------------------

    def sign_in() -> None:
        session.clear()
        session["in"], session.permanent = True, True

    @app.get("/signin/<token>")
    def one_time_link(token: str):
        if core.account.use_token(token):
            sign_in()
        return redirect("/")

    @app.get("/api/session")
    def who():
        return jsonify(signed_in=bool(session.get("in")), version=__version__ if session.get("in") else None)

    @app.post("/api/login")
    def login():
        good = core.account.check(str(body().get("password", "")), request.remote_addr or "")
        if good is None:
            raise Problem("Too many wrong passwords. Wait five minutes and try again.", 429)
        if not good:
            raise Problem("That password is not right.", 403)
        sign_in()
        return jsonify(ok=True)

    @app.post("/api/logout")
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.post("/api/password")
    def password():
        data = body()
        if core.account.check(str(data.get("current", "")), request.remote_addr or "") is not True:
            raise Problem("The current password is not right.", 403)
        try:
            core.account.set_password(str(data.get("new", "")))
        except ValueError as exc:
            raise Problem(f"The new password is too short: {exc}.") from exc
        app.secret_key = core.account.key
        sign_in()
        return jsonify(ok=True)

    # -- scans ------------------------------------------------------------------------------------

    def brief(scan: Scan) -> dict[str, Any]:
        meta = scan.meta
        info = meta.get("info", {})
        return {"id": scan.id, **{k: meta.get(k) for k in ("filename", "created", "status", "started", "finished", "summary", "icon", "error")},
                **{k: info.get(k) for k in ("name", "app_id", "version", "platform", "sha256", "size_bytes")}}

    @app.get("/api/scans")
    def scans():
        return jsonify(scans=[brief(s) for s in core.store.all()], max_upload=core.max_upload)

    @app.post("/api/scans")
    def upload():
        size = request.content_length
        if not size:
            raise Problem("The file is empty.")
        if size > core.max_upload:
            raise Problem(f"The file is larger than this server accepts ({core.max_upload >> 20} MB). "
                          "Start it with a higher --max-upload.", 413)
        if shutil.disk_usage(core.store.home).free < size + SPARE:
            raise Problem("There is not enough free disk space on the server for this file.", 507)
        folder = core.store.new_folder()
        try:
            left = size
            with (folder / "upload").open("wb") as out:
                while left and (chunk := request.stream.read(min(left, 1 << 20))):
                    out.write(chunk)
                    left -= len(chunk)
            if left:
                raise Problem("The upload was cut off. Please try again.")
            scan = core.store.add(folder, request.args.get("name", "app"))
        except archive.InvalidTarget as exc:
            text = str(exc).replace(str(folder / "upload"), "this file").replace("upload is", "this file is")
            raise Problem(f"{text[:1].upper()}{text[1:]}.") from exc
        finally:
            shutil.rmtree(folder, ignore_errors=True)  # renamed away when all went well
        return jsonify(brief(scan)), 201

    @app.get("/api/scans/<scan_id>")
    def details(scan_id: str):
        scan = find(scan_id)
        meta = scan.meta
        same = [{"id": s.id, "created": s.meta["created"], "status": s.status} for s in core.store.all()
                if s is not scan and s.meta.get("info", {}).get("sha256") == meta["info"].get("sha256")]
        return jsonify(**{**brief(scan), "info": meta["info"], "options": meta.get("options"), "same_file": same,
                          "queue": sum(s.status in ACTIVE for s in core.store.all()) if meta["status"] == "queued" else 0})

    @app.delete("/api/scans/<scan_id>")
    def delete(scan_id: str):
        scan = find(scan_id)
        if scan.status in ACTIVE:
            raise Problem("Stop the scan before deleting it.", 409)
        core.store.delete(scan)
        return jsonify(ok=True)

    @app.get("/api/scans/<scan_id>/icon")
    def icon(scan_id: str):
        path = find(scan_id).folder / "icon"
        kind = image_type(path.read_bytes()[:16]) if path.exists() else None
        if not kind:
            abort(404)
        reply = send_file(path, mimetype=kind)
        reply.headers["Cache-Control"] = "private, max-age=86400"
        return reply

    @app.get("/api/scans/<scan_id>/plan")
    def plan(scan_id: str):
        return jsonify(phases=phases_for(find(scan_id).meta["info"]["platform"]), mobsf=mobsf())

    @app.post("/api/scans/<scan_id>/start")
    def start(scan_id: str):
        scan, data = find(scan_id), body()
        if data.get("authorized") is not True:
            raise Problem("Confirm that you are authorized to test this app first.")
        chosen = data.get("phases")
        known = {p["id"]: p for p in phases_for(scan.meta["info"]["platform"])}
        if not isinstance(chosen, list) or not all(isinstance(p, str) for p in chosen) or not set(chosen) <= set(known):
            raise Problem("The list of phases is not valid.")
        if not chosen:
            raise Problem("Choose at least one phase.")
        limit = data.get("timeout")
        if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 86400):
            raise Problem("The time limit must be a number of seconds.")
        options = {"authorized": True, **{k: data.get(k) is True for k in ("online", "allow_upload", "dynamic", "show_secrets")},
                   "device": str(data.get("device") or "")[:100], "timeout": limit,
                   "enabled": [i for i in chosen if known[i]["opt_in"]],
                   "disabled": [i for i, p in known.items() if i not in chosen and not p["opt_in"]]}
        if scan.status in ACTIVE:
            raise Problem("This app is being scanned already.", 409)
        shutil.rmtree(scan.run_dir, ignore_errors=True)
        if not core.scans.add(scan, options=options, summary=None):
            raise Problem("This app is being scanned already.", 409)
        return jsonify(ok=True)

    @app.post("/api/scans/<scan_id>/stop")
    def stop(scan_id: str):
        core.scans.stop(find(scan_id))
        return jsonify(ok=True)

    @app.post("/api/scans/<scan_id>/resume")
    def resume(scan_id: str):
        scan = find(scan_id)
        if not scan.meta.get("options") or scan.status not in ("interrupted", "failed"):
            raise Problem("There is nothing to resume.", 409)
        if not core.scans.add(scan):
            raise Problem("This app is being scanned already.", 409)
        return jsonify(ok=True)

    @app.get("/api/scans/<scan_id>/results")
    def results(scan_id: str):
        return jsonify(find(scan_id).results())

    @app.get("/api/scans/<scan_id>/mobsf")
    def mobsf_results(scan_id: str):
        path = find(scan_id).run_dir / "artifacts" / "mobsf" / "report.json"
        if not path.exists():
            abort(404)
        return jsonify(mobsf_summary(read_json(path)))

    @app.get("/api/scans/<scan_id>/report.<any(html, md, json, sarif):kind>")
    def report_file(scan_id: str, kind: str):
        scan = find(scan_id)
        path = scan.run_dir / f"report.{kind}"
        if not path.exists():
            abort(404)
        name = re.sub(r"[^A-Za-z0-9._-]", "_", scan.meta["info"].get("app_id") or "app")
        reply = send_file(path, mimetype=REPORTS[kind], as_attachment="view" not in request.args, download_name=f"argus-{name}.{kind}")
        reply.headers["Content-Security-Policy"] = REPORT_CSP
        return reply

    @app.get("/api/scans/<scan_id>/artifacts.zip")
    def artifacts(scan_id: str):
        scan = find(scan_id)
        folder = scan.run_dir / "artifacts"
        if not folder.is_dir():
            abort(404)
        out = tempfile.TemporaryFile(dir=core.store.home)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=1, strict_timestamps=False) as zf:
            for path in sorted(folder.rglob("*")):
                if path.is_file() and not path.is_symlink():
                    zf.write(path, path.relative_to(folder))
        out.seek(0)
        return send_file(out, mimetype="application/zip", as_attachment=True, download_name=f"argus-raw-{scan.id}.zip")

    # -- looking inside the app -------------------------------------------------------------------

    @app.get("/api/scans/<scan_id>/manifest")
    def manifest(scan_id: str):
        scan = find(scan_id)
        try:
            return jsonify({**files.descriptor(scan.app, scan.run_dir / "artifacts"), "others": files.configuration(scan.run_dir)})
        except (ValueError, KeyError, RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
            raise Problem(f"It cannot be read: {exc}", 422) from exc

    @app.get("/api/scans/<scan_id>/files")
    def file_view(scan_id: str):
        root = find(scan_id).run_dir / "artifacts"
        path, query = request.args.get("path", ""), request.args.get("find", "")
        try:
            if query:
                if len(query) < 3:
                    raise Problem("Type at least three characters.")
                return jsonify(files.search(root, query))
            return jsonify(files.text(root, path) if "read" in request.args else files.listing(root, path))
        except files.NotShown as exc:
            raise Problem(str(exc), 422) from exc
        except (FileNotFoundError, PermissionError):
            abort(404)

    # -- tools, device and settings ---------------------------------------------------------------

    @app.get("/api/components")
    def components():
        return jsonify(**core.components.list(), command=core.commands.status())

    @app.post("/api/components/check")
    def check():
        core.components.check_soon()
        return jsonify(ok=True)

    @app.post("/api/components/<name>/install")
    def install(name: str):
        if name not in installer.RECIPES and name != "argus":
            abort(404)
        run_command(f"Installing {name}", name, ["install", "--update", name])
        return jsonify(ok=True)

    @app.get("/api/mobsf")
    def mobsf_state():
        return jsonify(**mobsf(), command=core.commands.status())

    @app.post("/api/mobsf/<any(start, stop):action>")
    def mobsf_action(action: str):
        run_command(f"{'Starting' if action == 'start' else 'Stopping'} MobSF", "mobsf", ["mobsf", action])
        return jsonify(ok=True)

    def run_command(title: str, target: str, argv: list[str]) -> None:
        if not core.commands.start(title, target, argv, core.components.check):
            raise Problem("Another installation is still running. Wait for it to finish.", 409)

    @app.get("/api/device/<any(android, ios):platform>")
    def device(platform: str):
        found, note = (devices.android if platform == "android" else devices.ios)(request.args.get("serial") or None)
        return jsonify(device=found, note=note)

    @app.get("/api/settings")
    def show_settings():
        saved = settings.load()
        keys = settings.api_keys(saved)
        return jsonify(keys=[{"id": k, "set": bool(keys.get(k)), "from_environment": bool(os.environ.get(env))}
                             for k, env in settings.API_KEYS.items()],
                       mobsf_url=saved.get("mobsf_url", "http://127.0.0.1:8000"), min_sdk=saved.get("min_sdk", 24),
                       updates=saved.get("updates", "ask"), settings_file=str(settings.config_path()), data_folder=str(core.store.home), version=__version__)

    @app.post("/api/settings")
    def save_settings():
        data = body()
        with core.settings_lock:
            saved = settings.load()
            keys = dict(saved.get("api_keys") or {})
            for name, value in (data.get("keys") or {}).items():
                if name not in settings.API_KEYS or not isinstance(value, str):
                    raise Problem("That key is not known.")
                if value := value.strip():
                    if not re.fullmatch(r"[\x21-\x7e]{1,500}", value):
                        raise Problem("An API key cannot contain spaces or special characters.")
                    keys[name] = value
                else:
                    keys.pop(name, None)
            saved["api_keys"] = keys
            if "mobsf_url" in data:
                url = str(data["mobsf_url"]).strip().rstrip("/")
                if not re.fullmatch(r"https?://[^\s/@]+", url):
                    raise Problem("Write the MobSF address like http://127.0.0.1:8000.")
                saved["mobsf_url"] = url
            if "min_sdk" in data:
                if not isinstance(data["min_sdk"], int) or not 1 <= data["min_sdk"] <= 100:
                    raise Problem("The minimum SDK must be a number.")
                saved["min_sdk"] = data["min_sdk"]
            if "updates" in data:
                if data["updates"] not in settings.UPDATES:
                    raise Problem("Choose what to do about new versions.")
                saved["updates"] = data["updates"]
            settings.save({k: v for k, v in saved.items() if v not in ({}, [], None)})
        return jsonify(ok=True)

    return app


def phases_for(platform: str) -> list[dict[str, Any]]:
    """The phases for this kind of app, and which of them would run as things are now."""
    saved = settings.load()
    config = config_for({}, saved, Path("."))
    off, on = set(saved.get("disabled") or ()), set(saved.get("enabled") or ())
    out = []
    for tool in registry(saved.get("external_tools")):
        if platform not in tool.platforms:
            continue
        network = tool.uses_network(config)
        out.append({"id": tool.id, "name": tool.name, "summary": tool.summary, "tier": tool.tier, "dynamic": tool.kind == "dynamic",
                    "opt_in": tool.opt_in, "network": network, "timeout": config.timeout_for(tool.id, tool.timeout),
                    "installed": tool.is_installed(), "hint": tool.install_hint(), "commercial": tool.commercial,
                    "needs_key": tool.api_key if tool.api_key and not config.api_keys.get(tool.api_key) else "",
                    "chosen": tool.id not in off and (not tool.opt_in or tool.id in on)})
    return out


def mobsf_summary(report: dict[str, Any]) -> dict[str, Any]:
    """The parts of MobSF's report that the other tools have no equivalent for. Secrets are left out here;
    they are in the findings, where they are redacted."""

    def rows(value: Any) -> list:
        return value if isinstance(value, list) else []

    def flat(items: list, key: str) -> list[dict[str, str]]:
        found: dict[str, str] = {}
        for item in items:
            if isinstance(item, dict):
                for value in rows(item.get(key)):
                    found.setdefault(str(value), str(item.get("path", "")))
        return [{"value": v, "path": p} for v, p in sorted(found.items())][:2000]

    appsec = report.get("appsec") if isinstance(report.get("appsec"), dict) else {}
    trackers = report.get("trackers") if isinstance(report.get("trackers"), dict) else {}
    domains = report.get("domains") if isinstance(report.get("domains"), dict) else {}
    permissions = report.get("permissions") if isinstance(report.get("permissions"), dict) else {}
    return {
        "score": appsec.get("security_score"), "version": str(report.get("version", "")),
        # In iOS programs MobSF also takes names from the code, such as "Data:block:", for addresses.
        "urls": [u for u in flat(rows(report.get("urls")), "urls") if "://" in u["value"]], "emails": flat(rows(report.get("emails")), "emails"),
        "trackers": [{"name": str(t.get("name", "")), "categories": str(t.get("categories", ""))}
                     for t in rows(trackers.get("trackers")) if isinstance(t, dict)],
        "tracker_database": trackers.get("total_trackers"),
        "domains": [{"name": str(name), "ip": str((d.get("geolocation") or {}).get("ip", "")),
                     "country": str((d.get("geolocation") or {}).get("country_long", "")), "bad": d.get("bad") == "yes"}
                    for name, d in sorted(domains.items()) if isinstance(d, dict)][:2000],
        "permissions": {str(k): {"status": str(v.get("status", "")), "info": str(v.get("info", "")),
                                 "description": str(v.get("description") or v.get("reason") or "")}
                        for k, v in permissions.items() if isinstance(v, dict)},
    }
