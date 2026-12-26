"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import re
import signal
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import (
    __version__,
    archive,
    device_setup,
    devices,
    doctor,
    hints,
    installer,
    mobsf_server,
    patch,
    proc,
    report,
    settings,
    ui,
    updates,
    versions,
    wizard,
)
from .manager import PhaseManager
from .model import SEVERITIES, PhaseResult, RunConfig, Skip, Status, Target, ToolError, ToolTimeout
from .tools import registry
from .tools.base import Tool
from .ui import SEVERITY_COLOUR, bad, good, info, paint, phase_line, say, warn
from .web import launch

EXIT_OK, EXIT_ERROR, EXIT_FINDINGS, EXIT_INTERRUPTED = 0, 1, 2, 130


UPDATE_WAIT = 4  # seconds to wait for release servers before carrying on without them


class UsageError(Exception):
    pass


def positive(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def split(values: list[str] | None) -> set[str]:
    return {v.strip().lower().replace("_", "-") for item in values or [] for v in item.split(",")
            if v.strip() and v.strip().lower() != "none"}


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="argus", description="Guided mobile app penetration testing. "
                                "Without arguments it opens the console. `argus scan` asks you everything instead.")
    p.add_argument("--version", action="version", version=f"argus {__version__}")
    sub = p.add_subparsers(dest="command", metavar="command")

    c = sub.add_parser("console", help="interactive console: set options, choose phases, run, read findings (the default)")
    c.add_argument("-q", "--quiet", action="store_true", help="no banner")
    c.add_argument("-r", "--resource", type=Path, metavar="FILE", help="run the commands in this file first")
    c.add_argument("-x", "--execute", metavar="COMMANDS", help="run these commands first, separated by semicolons")
    s = sub.add_parser("scan", help="scan an APK or IPA; asks for what you leave out")
    s.add_argument("file", nargs="?", help="APK or IPA; asked for when left out")
    s.add_argument("--target", dest="file_flag", metavar="FILE", help="same as the positional file")
    s.add_argument("--type", choices=("auto", "apk", "ipa", "file", "skip"), default="auto",
                   help="'file' runs only the secret scanner on any file; 'skip' writes a report without a target")
    s.add_argument("--authorized", action="store_true", help="confirm you are authorized to test this app")
    s.add_argument("--non-interactive", action="store_true", help="never ask; needs --authorized")
    s.add_argument("--dynamic", action="store_true", help="run the device phases")
    s.add_argument("--device", metavar="SERIAL", help="which device to use")
    net = s.add_mutually_exclusive_group()
    net.add_argument("--offline", action="store_true", help="contact no outside service, not even for version checks")
    net.add_argument("--online", action="store_true", help="allow outside services that have an API key")
    s.add_argument("--allow-upload", action="store_true", help="let those services receive the file, not just its hash")
    s.add_argument("--skip", action="append", metavar="IDS", help="phases to turn off, comma separated")
    s.add_argument("--only", action="append", metavar="IDS", help="run only these phases")
    s.add_argument("--enable", action="append", metavar="IDS", help="advanced phases to turn on")
    s.add_argument("--timeout", type=positive, metavar="SEC", help="time limit for every phase")
    s.add_argument("--phase-timeout", action="append", default=[], metavar="ID=SEC", help="time limit for one phase")
    s.add_argument("--format", action="append", metavar="LIST", help="html, json, sarif, all; Markdown is always written")
    s.add_argument("--output", type=Path, metavar="DIR", help="results folder (default ./argus-results/<app>-<time>)")
    s.add_argument("--resume", type=Path, metavar="DIR", help="continue an interrupted run")
    s.add_argument("--fail-on", choices=(*SEVERITIES, "none"), default="high", help="lowest severity that gives exit code 2")
    s.add_argument("--no-redact", action="store_true", help="show secrets in full in the reports")
    s.add_argument("--save-config", action="store_true", help="remember these choices and API keys")

    ls = sub.add_parser("phases", help="list every phase")
    ls.add_argument("--json", action="store_true")
    v = sub.add_parser("versions", help="compare installed tools with their latest release")
    v.add_argument("--offline", action="store_true")
    v.add_argument("--json", action="store_true")
    i = sub.add_parser("install", help="install or update the tools Argus runs")
    i.add_argument("names", nargs="*", metavar="NAME", help="tools or groups: core (default), docker, dynamic, advanced, all")
    i.add_argument("--update", action="store_true", help="also update tools that have a newer release")
    i.add_argument("--dry-run", action="store_true", help="only show what would be done")
    u = sub.add_parser("update", help="look for new releases of MobSF, every tool and Argus, and install them")
    u.add_argument("names", nargs="*", metavar="NAME", help="only these; everything outdated when left out")
    u.add_argument("-y", "--yes", action="store_true", help="do not ask before installing")
    u.add_argument("--check", action="store_true", help="only show what is new; exit code 2 if something is")
    u.add_argument("--json", action="store_true", help="the same as --check, for scripts")
    launch.options(sub.add_parser("web", help="start the web version on this computer"))
    doc = sub.add_parser("doctor", help="find missing or broken dependencies and say how to fix them")
    doc.add_argument("--fix", action="store_true", help="install broken tools again")
    doc.add_argument("--offline", action="store_true", help="do not test the internet connection")
    d = sub.add_parser("device", help="prepare a rooted Android test device")
    d.add_argument("action", choices=("status", "setup", "stop"))
    d.add_argument("--device", metavar="SERIAL")
    d.add_argument("--drozer", action="store_true", help="also install the Drozer agent app")
    pa = sub.add_parser("patch", help="make and sign a test copy of an APK that accepts your proxy's certificate")
    pa.add_argument("file")
    pa.add_argument("-o", "--output", metavar="FILE")
    pa.add_argument("--authorized", action="store_true", help="confirm you are authorized to test this app")
    pa.add_argument("--debuggable", action="store_true", help="also mark the copy as debuggable")
    pa.add_argument("--gadget", action="store_true", help="also build in Frida with the pinning bypass, for devices without root")
    pa.add_argument("--sign-only", action="store_true", help="change nothing, only align and sign again")
    m = sub.add_parser("mobsf", help="start, stop or check a private MobSF server in Docker")
    m.add_argument("action", choices=("start", "stop", "status"))
    m.add_argument("--port", type=positive, default=8000)
    m.add_argument("--online", action="store_true", help="let MobSF look up the app and its domains on the internet")
    return p


# -- scan ---------------------------------------------------------------------------------------------


def config_from(args: argparse.Namespace, saved: dict, tools: list[Tool]) -> RunConfig:
    known = {t.id for t in tools}
    config = RunConfig(
        authorized=args.authorized,
        dynamic=args.dynamic or bool(saved.get("dynamic")),
        offline=not args.online if (args.online or args.offline) else saved.get("offline", True),
        api_keys=settings.api_keys(saved),
        disabled=split(args.skip) | set(saved.get("disabled") or ()),
        enabled=split(args.enable) | set(saved.get("enabled") or ()),
        only=split(args.only),
        timeout=args.timeout or saved.get("timeout"),
        phase_timeouts=dict(saved.get("phase_timeouts") or {}),
        redact=not args.no_redact,
        allow_upload=args.allow_upload,
        fail_on=args.fail_on,
        min_sdk=saved.get("min_sdk", 24),
        mobsf_url=saved.get("mobsf_url", "http://127.0.0.1:8000").rstrip("/"),
        options=dict(saved.get("options") or {}),
    )
    # A flag given now beats a choice saved earlier.
    config.disabled -= split(args.enable) | (split(args.only) - split(args.skip))
    for flag, ids in (("--skip", split(args.skip)), ("--only", config.only), ("--enable", split(args.enable))):
        if unknown := ids - known:
            raise UsageError(f"{flag}: no such phase: {', '.join(sorted(unknown))}. See: argus phases")
    for item in args.phase_timeout:
        if "=" not in item:
            raise UsageError(f"--phase-timeout {item}: write it as ID=SECONDS")
        try:
            wizard.apply_timeout(config, item, known)
        except ValueError as exc:
            raise UsageError(f"--phase-timeout: {exc}") from exc
    formats = split(args.format) or set(saved.get("formats") or settings.FORMATS)
    if "all" in formats:
        formats = set(settings.FORMATS)
    if unknown := formats - set(settings.FORMATS) - {"markdown"}:
        raise UsageError(f"--format: unknown format {', '.join(sorted(unknown))}")
    config.formats = [f for f in settings.FORMATS if f == "md" or f in formats]
    return config


def new_run_dir(target: Target | None) -> Path:
    name = re.sub(r"[^A-Za-z0-9._-]", "_", (target.app_id if target else "") or "no-target").strip(".")[:80] or "app"
    base = Path("argus-results") / f"{name}-{datetime.now():%Y%m%d-%H%M%S}"
    path, n = base, 2
    while path.exists():
        path, n = Path(f"{base}-{n}"), n + 1
    return path


def ask_everything(args, tools: list[Tool], config: RunConfig) -> tuple[Target | None, dict[str, str]]:
    say(paint("Argus", "bold") + " · guided mobile application penetration testing\n")
    path = args.file or args.file_flag
    if path:
        target = archive.inspect(path, None if args.type == "auto" else args.type)
        good(f"{target.platform}: {target.app_id or 'no app id'} {target.version}")
    elif args.type == "skip":
        target = None
    else:
        target = wizard.ask_target()
    if target is None:
        return None, {}
    if not config.authorized:
        wizard.ask_authorization()
        config.authorized = True
    if target.platform == "file":
        return target, {}
    if not args.dynamic:
        wizard.ask_dynamic(target, config, args.device)
    else:
        info(f"Device: {devices.confirm(target.platform, config, args.device)}")
    typed = {} if args.offline or args.online else wizard.ask_network(target, tools, config)
    if not (args.only or args.skip):
        wizard.ask_phases(target, tools, config)
    if not (args.timeout or args.phase_timeout):
        wizard.ask_timeouts(target, tools, config)
    if not args.format:
        wizard.ask_formats(config)
    return target, typed


def save_choices(saved: dict, config: RunConfig) -> Path:
    data = {**saved, "offline": config.offline, "disabled": sorted(config.disabled), "enabled": sorted(config.enabled),
            "formats": config.formats, "api_keys": config.api_keys}
    if config.timeout:
        data["timeout"] = config.timeout
    if config.phase_timeouts:
        data["phase_timeouts"] = config.phase_timeouts
    return settings.save({k: v for k, v in data.items() if v not in ({}, [], None)})


def add_versions(results: list[PhaseResult], tools: list[Tool], online: bool) -> None:
    ran = {r.id: r for r in results if r.status in (Status.SUCCESS, Status.FAILED, Status.TIMEOUT)}
    for found in versions.check([t for t in tools if t.id in ran], online):
        ran[found.id].version = ran[found.id].version or found.installed
        ran[found.id].outdated = found.outdated


def expected(result: PhaseResult, config: RunConfig) -> bool:
    """Phases left out by choice or by the kind of app. One line at the end counts them; the report says why."""
    chosen = {Skip.NOT_OPTED_IN.value, Skip.PLATFORM.value, *(() if config.dynamic else (Skip.NO_DEVICE.value,)), Skip.OFFLINE.value}
    return result.status == Status.DISABLED or result.status == Status.SKIPPED and result.code in chosen


def cmd_scan(args: argparse.Namespace, saved: dict | None = None) -> int:
    """``saved`` replaces the settings file; the console passes what the user set there."""
    saved = settings.load() if saved is None else saved
    tools = registry(saved.get("external_tools"))
    config = config_from(args, saved, tools)
    started = datetime.now(timezone.utc)
    path = args.file or args.file_flag
    if args.resume and not (args.resume / "state.json").is_file():
        raise UsageError(f"{args.resume} has no saved run to continue")
    if args.non_interactive:
        typed: dict[str, str] = {}
        if args.type == "skip":
            target = None
        else:
            if not path:
                raise UsageError("--non-interactive needs a file")
            if not config.authorized:
                raise UsageError("--non-interactive needs --authorized, your confirmation that you may test this app")
            target = archive.inspect(path, None if args.type == "auto" else args.type)
        if target and config.dynamic:
            info(f"Device: {devices.confirm(target.platform, config, args.device)}")
    else:
        try:
            target, typed = ask_everything(args, tools, config)
        except wizard.Declined:
            warn("Stopped. Nothing was run and nothing was written.")
            return EXIT_ERROR

    config.run_dir = args.run_dir = (args.resume or args.output or new_run_dir(target)).resolve()
    try:
        config.run_dir.mkdir(parents=True, exist_ok=True)
        config.run_dir.chmod(0o700)
    except OSError as exc:
        raise UsageError(f"cannot write to {config.run_dir}: {exc.strerror}") from exc

    if target is None:
        data = report.build(None, config, [], started)
        for file in report.write(data, config.run_dir, config.formats):
            good(f"Wrote {file}")
        info("No target was analyzed.")
        return EXIT_OK

    if args.save_config:
        good(f"Saved your choices to {save_choices(saved, config)}")
    elif typed and wizard.yes_no("Save the API keys for next time (readable only by you)?"):
        settings.save({**saved, "api_keys": {**(saved.get("api_keys") or {}), **typed}})

    live = ui.Live()

    def on_event(event: str, tool: Tool, result: PhaseResult | None) -> None:
        done, total = manager.counts()
        if event == "start":
            live.start(f"[{done + 1}/{total}] {tool.name}", config.timeout_for(tool.id, tool.timeout))
        elif event == "step":
            live.step(result.reason or "")
        elif event == "end" and not expected(result, config):
            live.line(phase_line(result))
            if result.attempts and result.status == Status.SUCCESS:
                info(f"           {tool.name}: the usual way failed, {result.attempts[-1]}"[:150])

    manager = PhaseManager(tools, target, config, on_event)
    if args.resume:
        try:
            info(f"Continuing: {manager.load()} phases were already finished.")
        except (ValueError, KeyError, TypeError) as exc:
            raise UsageError(f"cannot continue {args.resume}: {exc}") from exc
    info(f"Scanning {target.path.name} ({target.sha256[:12]}…)")
    previous = signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        results = manager.run()
    finally:
        live.close()
        signal.signal(signal.SIGTERM, previous)
    try:
        add_versions(results, tools, not config.offline)
    except KeyboardInterrupt:
        manager.interrupted = True
    manager.save()
    data = report.build(target, config, results, started, {t.id: t for t in tools}, manager.interrupted)
    files = report.write(data, config.run_dir, config.formats)

    say("\n" + "   ".join(paint(f"{s.capitalize()} {data['summary'][s]}", SEVERITY_COLOUR[s]) for s in SEVERITIES))
    info("Phases: " + ", ".join(f"{n} {s.lower()}" for s, n in sorted(data["statuses"].items())))
    quiet = sum(expected(r, config) for r in results)
    if quiet:
        info(f"{quiet} phases are turned off, need --dynamic, --online or --enable, or are for another kind of app. The report lists them.")
    if data["categories"]:
        info("Extracted: " + ", ".join(f"{c['name']} {c['count']}" for c in data["categories"]))
    for file in files:
        good(f"Wrote {file}")
    if manager.interrupted:
        warn(f"Interrupted. Continue with: argus scan {target.path} --resume {config.run_dir}")
        return EXIT_INTERRUPTED
    return report.exit_code(data, config.fail_on)


# -- the other commands -------------------------------------------------------------------------------


def cmd_phases(args: argparse.Namespace) -> int:
    tools = registry(settings.load().get("external_tools"))
    if args.json:
        say(json.dumps([{"id": t.id, "name": t.name, "platforms": t.platforms, "kind": t.kind, "tier": t.tier,
                         "license": t.license, "commercial": t.commercial, "timeout": t.timeout, "opt_in": t.opt_in,
                         "network": t.network, "installed": t.is_installed()} for t in tools], indent=2))
        return EXIT_OK
    say(f"{'ID':<17}{'PLATFORM':<14}{'KIND':<10}{'TIER':<10}{'INSTALLED':<11}LICENSE")
    for t in tools:
        state = "yes" if t.is_installed() else "no"
        say(f"{t.id:<17}{'+'.join(t.platforms):<14}{t.kind:<10}{t.tier:<10}{state:<11}"
            f"{t.license}{' (commercial)' if t.commercial else ''}")
    return EXIT_OK


def cmd_versions(args: argparse.Namespace) -> int:
    found = updates.status(refresh=not args.offline)
    if args.json:
        say(json.dumps([vars(c) for c in found.components], indent=2))
        return EXIT_OK
    say(f"{'TOOL':<20}{'INSTALLED':<16}{'LATEST':<16}STATUS")
    for c in found.components:
        state = {True: paint("outdated", "yellow"), False: paint("current", "green"), None: "unknown"}[c.outdated]
        if not c.installed:
            state = paint("not installed", "dim")
        say(f"{c.name:<20}{c.installed or '-':<16}{c.latest or '-':<16}{state}")
    if args.offline:
        info(f"Latest versions as of {found.checked_at or 'never; run it without --offline once'}")
    if found.outdated:
        warn(f"{len(found.outdated)} outdated. Update with: argus update")
    return EXIT_OK


def list_updates(components: list[updates.Component]) -> None:
    warn(f"{len(components)} update{'s' * (len(components) != 1)} available: "
         + ", ".join(f"{c.name} {c.installed} to {c.latest}" for c in components))


def apply_updates(components: list[updates.Component]) -> bool:
    failed = installer.install(updates.names(components), update=True)
    if failed:
        warn(f"Not updated: {', '.join(failed)}. The versions you have still work.")
    behind = {c.id for c in updates.status().outdated} & {c.id for c in components} - set(failed)
    if "argus" in {c.id for c in components} - set(failed):
        info("Start Argus again to use its new version.")
        behind.discard("argus")
    if behind:
        info(f"Still behind: {', '.join(sorted(behind))}. The newest release is not available for this system yet.")
    return not failed


def offer_updates(found: updates.Status, saved: dict) -> None:
    """Tell the user what is new. Ask once for each set of releases, or just install them if the settings say so."""
    news = [c for c in found.outdated if c.update]
    if not news:
        return
    list_updates(news)
    if updates.mode(saved) == "auto":
        apply_updates(news)
    elif updates.declined(news):
        info("Install them any time with: argus update")
    elif wizard.yes_no("Install them now?"):
        apply_updates(news)
    else:
        updates.decline(news)
        info("Not now. Install them any time with: argus update")


def start_check(saved: dict) -> updates.Check | None:
    """Look for updates beside the user's work. Only for a person at a terminal, and not if they turned it off."""
    if updates.mode(saved) == "never" or not ui.at_terminal():
        return None
    return updates.Check()


def cmd_update(args: argparse.Namespace) -> int:
    known = {t[0] for t in updates._sources()}
    wanted = {{"frida-tools": "frida"}.get(n.lower(), n.lower()) for n in args.names}
    if unknown := wanted - known:
        raise UsageError(f"no such tool: {', '.join(sorted(unknown))}. See: argus versions")
    if not args.json:
        info("Looking for new releases …")
    found = updates.status(refresh=True)
    news = [c for c in found.outdated if not wanted or c.id in wanted]
    if args.json:
        say(json.dumps({"checked_at": found.checked_at, "outdated": [vars(c) for c in news]}, indent=2))
        return EXIT_FINDINGS if news else EXIT_OK
    if not any(c.latest for c in found.components):
        raise UsageError("no release server answered. Check the connection with: argus doctor")
    if not news:
        good("Everything you have installed is up to date.")
        return EXIT_OK
    list_updates(news)
    for c in news:
        if not c.update:
            info(f"{c.name} comes from your system. Update it with: sudo apt upgrade")
    news = [c for c in news if c.update]
    if args.check:
        return EXIT_FINDINGS
    if not news or not (args.yes or wizard.yes_no("Install them now?", default=True)):
        return EXIT_OK
    return EXIT_OK if apply_updates(news) else EXIT_ERROR


def cmd_doctor(args: argparse.Namespace) -> int:
    info("Checking Argus and its tools …")
    results = doctor.examine(args.offline)
    for r in results:
        {"good": good, "info": info, "warn": warn, "bad": bad}[r.level](f"{r.name:<20} {r.text}")
        if r.fix:
            say(f"{'':<25}Fix: {r.fix}")
    broken = [r for r in results if r.level == "bad"]
    if not broken:
        good("Nothing is broken.")
        return EXIT_OK
    if args.fix and any(r.repair for r in broken):
        info("Installing the broken tools again")
        failed = doctor.repair(results)
        left = [r.name for r in broken if not r.repair or r.repair in failed]
        (warn if left else good)(f"Still to fix: {', '.join(left)}" if left else "Repaired.")
        return EXIT_ERROR if left else EXIT_OK
    warn(f"{len(broken)} to fix" + (". Repair the tools with: argus doctor --fix" if any(r.repair for r in broken) else ""))
    return EXIT_ERROR


def cmd_install(args: argparse.Namespace) -> int:
    info(f"Installing into {proc.tools_home()}")
    failed = installer.install(args.names, args.update, args.dry_run)
    if failed:
        warn(f"Not installed: {', '.join(failed)}. Their phases will be skipped, and the report will say so.")
    return EXIT_ERROR if failed else EXIT_OK


def cmd_device(args: argparse.Namespace) -> int:
    return EXIT_OK if {"status": device_setup.status, "setup": device_setup.setup, "stop": device_setup.stop}[args.action](
        args.device, **({"drozer": args.drozer} if args.action == "setup" else {})) else EXIT_ERROR


def cmd_patch(args: argparse.Namespace) -> int:
    if not args.authorized:
        try:
            wizard.ask_authorization()
        except wizard.Declined:
            warn("Stopped. Nothing was changed.")
            return EXIT_ERROR
    path = patch.patch(args.file, args.output, args.debuggable, args.gadget, args.sign_only)
    good(f"Wrote {path}. Remove the original app from the device before you install it.")
    return EXIT_OK


def cmd_mobsf(args: argparse.Namespace) -> int:
    if args.action == "start":
        mobsf_server.start(args.port, args.online)
    elif args.action == "stop":
        mobsf_server.stop()
    else:
        return EXIT_OK if mobsf_server.status() else EXIT_ERROR
    return EXIT_OK


def cmd_console(args: argparse.Namespace) -> int:
    from .console import Console  # it imports this module

    return Console().start(args.quiet, args.resource, args.execute)


def dispatch(args: argparse.Namespace) -> int:
    commands = {"console": cmd_console, "scan": cmd_scan, "phases": cmd_phases, "versions": cmd_versions, "install": cmd_install, "update": cmd_update, "doctor": cmd_doctor, "web": launch.run,
                "mobsf": cmd_mobsf, "device": cmd_device, "patch": cmd_patch}
    saved = settings.load() if args.command == "scan" and not (args.non_interactive or args.offline) else None
    check = start_check(saved) if saved is not None else None
    if check:
        info("Checking for updates …")
        if found := check.wait(UPDATE_WAIT):
            offer_updates(found, saved)
    code = commands[args.command](args)
    if check and not found and (late := check.wait(0)) and late.outdated:
        list_updates(late.outdated)
        info("Install them with: argus update")
    return code


# What a user can cause and should read as one line, not a traceback.
EXPECTED = (UsageError, settings.ConfigError, archive.InvalidTarget, installer.InstallError, mobsf_server.ServerError,
            ToolError, ToolTimeout)


def main(argv: list[str] | None = None) -> int:
    proc.activate_tools_path()
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # an old locale must not turn a dash into a crash
    args = parser().parse_args((sys.argv[1:] if argv is None else argv) or ["console"])
    try:
        return dispatch(args)
    except EXPECTED as exc:
        print(f"[-] argus: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except EOFError:
        print("[-] argus: no answer was given; use --non-interactive --authorized in scripts", file=sys.stderr)
        return EXIT_ERROR
    except ImportError as exc:
        print(f"[-] argus: {hints.with_advice(f'ImportError: {exc}')}. If that does not help, run the install script again.",
              file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        proc.kill_active()
        print("\n[!] argus: stopped", file=sys.stderr)
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        sys.stderr.close()
        return EXIT_ERROR
