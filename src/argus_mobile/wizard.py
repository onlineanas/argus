"""The guided questions. Every answer narrows the ones that follow, and nothing is asked twice."""

from __future__ import annotations

from . import archive, devices, settings
from .model import RunConfig, Target
from .tools.base import Tool
from .ui import ask, ask_secret, paint, say, yes_no


class Declined(Exception):
    """The user did not confirm that they are authorized."""


def ask_target() -> Target | None:
    """Steps 1 and 3: the file, and what it is. None means the user has no target."""
    while True:
        kind = ask("What do you want to test? apk, ipa, or skip", "apk").lower()
        if kind == "skip":
            return None
        if kind in ("apk", "ipa"):
            break
        say("  Please type apk, ipa or skip.")
    while True:
        path = ask(f"Path to the {kind.upper()} file (or skip)").strip("'\"")
        if path.lower() == "skip":
            return None
        if not path:
            continue
        try:
            target = archive.inspect(path, kind)
        except archive.InvalidTarget as exc:
            say(paint(f"  {exc}", "red"))
            continue
        say(paint(f"  {target.platform}: {target.app_id or 'no app id'} {target.version}", "green"))
        return target


def ask_authorization() -> None:
    """Step 2."""
    say()
    say("Testing an app without permission is illegal in most countries.")
    if not yes_no("I confirm I am authorized to test this application"):
        raise Declined()


def ask_dynamic(target: Target, config: RunConfig, wanted: str | None = None) -> None:
    """Step 4."""
    kind = "rooted Android device or emulator" if target.platform == "android" else "jailbroken iOS device"
    config.dynamic = yes_no(f"Is a {kind} connected right now for dynamic analysis?")
    if config.dynamic:
        note = devices.confirm(target.platform, config, wanted)
        say(paint(f"  {note}", "green" if config.device else "yellow"))


def ask_network(target: Target, tools: list[Tool], config: RunConfig) -> dict[str, str]:
    """Step 5. Returns keys typed now, so the caller can offer to save them."""
    names = [t.name for t in tools if t.network and target.platform in t.platforms and t.id not in config.disabled]
    if not names:
        return {}
    config.offline = not yes_no(f"Allow phases that contact outside services ({', '.join(names)})?")
    typed: dict[str, str] = {}
    if config.offline:
        return typed
    config.allow_upload = yes_no("If a service does not know this file yet, may Argus upload the file itself?")
    for tool in tools:
        key = tool.api_key
        if tool.network and key and target.platform in tool.platforms and not config.api_keys.get(key) \
                and tool.id not in config.disabled:
            if value := ask_secret(f"{tool.name} API key (Enter to skip this one)"):
                config.api_keys[key] = typed[key] = value
    return typed


def applicable(target: Target, tools: list[Tool], config: RunConfig) -> list[Tool]:
    """Phases the earlier answers have not already ruled out."""
    return [
        t for t in tools
        if target.platform in t.platforms
        and not (t.kind == "dynamic" and not config.device)
        and not (t.uses_network(config) and config.offline)
        and not (t.api_key and not config.api_keys.get(t.api_key))
    ]


def ask_phases(target: Target, tools: list[Tool], config: RunConfig) -> None:
    """Step 6."""
    choices = applicable(target, tools, config)
    chosen = {t.id for t in choices if t.id not in config.disabled and (not t.opt_in or t.id in config.enabled)}
    by_number = {str(i): t for i, t in enumerate(choices, 1)}
    while True:
        say()
        for number, tool in by_number.items():
            mark = paint("[x]", "green") if tool.id in chosen else "[ ]"
            notes = [n for n, on in (("advanced, slow", tool.opt_in), ("not installed", not tool.is_installed())) if on]
            say(f"  {number:>2} {mark} {tool.id:<16} {tool.summary}{paint(' (' + ', '.join(notes) + ')', 'dim') if notes else ''}")
        answer = ask("Numbers or names to switch on or off, or Enter to continue").replace(",", " ").split()
        if not answer:
            break
        for item in answer:
            tool = by_number.get(item) or next((t for t in choices if t.id == item.lower()), None)
            if tool is None:
                say(paint(f"  {item} is not in the list", "red"))
            else:
                chosen ^= {tool.id}
    config.disabled |= {t.id for t in choices if t.id not in chosen and not t.opt_in}
    config.disabled -= chosen
    config.enabled = (config.enabled - {t.id for t in choices}) | {t.id for t in choices if t.opt_in and t.id in chosen}


def ask_timeouts(target: Target, tools: list[Tool], config: RunConfig) -> None:
    """Step 7."""
    chosen = [t for t in applicable(target, tools, config)
              if t.id not in config.disabled and t.is_installed() and (not t.opt_in or t.id in config.enabled)]
    budget = sum(config.timeout_for(t.id, t.timeout) for t in chosen)
    say(f"\n  {len(chosen)} phases, at most {budget // 60} minutes in total. Most finish far sooner.")
    while answer := ask("Time limit: Enter keeps the defaults, 600 sets all, ghidra=1800 sets one"):
        try:
            apply_timeout(config, answer, {t.id for t in tools})
            say(paint("  Set. Add another, or press Enter to continue.", "dim"))
        except ValueError as exc:
            say(paint(f"  {exc}", "red"))


def apply_timeout(config: RunConfig, text: str, known: set[str]) -> None:
    for item in text.replace(",", " ").split():
        name, sep, value = item.rpartition("=")
        if not value.isdigit() or int(value) < 1:
            raise ValueError(f"{item}: the limit must be a whole number of seconds")
        if not sep:
            config.timeout = int(value)
        elif name in known:
            config.phase_timeouts[name] = int(value)
        else:
            raise ValueError(f"{name} is not a phase")


def ask_formats(config: RunConfig) -> None:
    """Step 8."""
    while True:
        answer = ask("Report formats besides Markdown: html, json, sarif, all or none", "all").lower()
        wanted = set(answer.replace(",", " ").split())
        if wanted == {"all"}:
            wanted = set(settings.FORMATS)
        elif wanted == {"none"}:
            wanted = set()
        if wanted <= set(settings.FORMATS):
            config.formats = [f for f in settings.FORMATS if f == "md" or f in wanted]
            return
        say("  Please choose from html, json, sarif, all or none.")
