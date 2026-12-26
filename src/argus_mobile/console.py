"""The interactive console, in the style testers know from msfconsole: set options, pick phases, run, read findings.

It has no scanning logic. `run` hands the options to the same function as `argus scan`.
"""

from __future__ import annotations

import cmd
import difflib
import glob
import json
import os
import random
import re
import shlex
import shutil
import sys
import textwrap
from dataclasses import dataclass
from pathlib import Path

from . import __version__, archive, cli, devices, identify, owasp, proc, report, settings, updates, wizard
from .model import SEVERITIES, PhaseResult, RunConfig, Target
from .tools import registry
from .tools.base import Tool
from .tools.common import locations
from .ui import SEVERITY_COLOUR, ask_secret, bad, good, info, mark, paint, say, warn

EYE = r"""
                 .-=========-.
             .-='  .-"^"-.   '=-.
          .-'    /  .---.  \     '-.
        <       |  ( (@) )  |       >
          '-.    \  '---'  /     .-'
             '=-.  '-._.-'   .-='
                 '-=========-'
     _    ____   ____ _   _ ____
    / \  |  _ \ / ___| | | / ___|
   / _ \ | |_) | |  _| | | \___ \
  / ___ \|  _ <| |_| | |_| |___) |
 /_/   \_\_| \_\\____|\___/|____/
"""
TIPS = (
    "Run one phase on its own with use secrets, then run",
    "Search phases by word, platform or group: search platform:ios tier:static",
    "Not sure what to set? Type wizard and Argus asks you step by step",
    "Turn slow phases on with enable ghidra, and off again with disable ghidra",
    "Read the worst results first with findings high",
    "See the passwords, keys and addresses found in the app with loot",
    "Put commands in a file and replay them with argus console -r file",
    "Press Tab to complete commands, options, phases and file names",
    "Nothing leaves your computer until you set ONLINE yes",
)


@dataclass
class Option:
    value: str
    required: bool
    help: str
    kind: str = "text"  # text, bool, number, phases, or the allowed words separated by |


def options() -> dict[str, Option]:
    """What `show options` lists, before the settings file is applied."""
    return {
        "TARGET": Option("", True, "The APK or IPA to test", "path"),
        "AUTHORIZED": Option("no", True, "You confirm that you may test this app", "bool"),
        "TYPE": Option("auto", True, "auto, apk, ipa, or file to scan any file for secrets", "auto|apk|ipa|file"),
        "DYNAMIC": Option("no", True, "Run phases on a rooted, emulated or jailbroken device", "bool"),
        "DEVICE": Option("", False, "Which device, if several are connected"),
        "DYNAMIC_SECONDS": Option("60", True, "How long to watch the app on the device", "number"),
        "ONLINE": Option("no", True, "Allow lookups at outside services", "bool"),
        "UPLOAD": Option("no", True, "Let those services receive the file itself", "bool"),
        "SKIP": Option("", False, "Phases to leave out; disable adds to it", "phases"),
        "ENABLE": Option("", False, "Advanced phases to add; enable adds to it", "phases"),
        "ONLY": Option("", False, "Run just these phases", "phases"),
        "TIMEOUT": Option("", False, "Time limit in seconds for every phase", "number"),
        "PHASE_TIMEOUT": Option("", False, "Limits for single phases, such as jadx=900,ghidra=3600", "timeouts"),
        "FORMATS": Option("all", True, "html, json, sarif, all or none; Markdown is always written", "formats"),
        "OUTPUT": Option("", False, "Results folder; empty makes a new one for each run", "path"),
        "FAIL_ON": Option("high", True, "Lowest severity that counts as a failed check", "|".join((*SEVERITIES, "none"))),
        "MIN_SDK": Option("24", True, "Report Android apps that install below this SDK level", "number"),
        "REDACT": Option("yes", True, "Hide secrets in the reports", "bool"),
        "UPDATES": Option("ask", True, "New releases when Argus starts: ask, auto (install them) or never (do not look)",
                          "|".join(settings.UPDATES)),
        "MOBSF_URL": Option("http://127.0.0.1:8000", True, "Address of your MobSF server"),
        **{f"{name.upper()}_KEY": Option("", False, f"API key for {name}; leave out the value to type it unseen", "secret")
           for name in settings.API_KEYS},
    }


def yes(value: str) -> bool:
    return value == "yes"


class Console(cmd.Cmd):
    doc_header = "Commands (help <command> explains one)"
    ruler = "-"

    def __init__(self) -> None:
        super().__init__()
        self.saved = settings.load()
        self.tools: list[Tool] = registry(self.saved.get("external_tools"))
        self.by_id = {t.id: t for t in self.tools}
        self.options = options()
        self.module: Tool | None = None
        self.target: Target | None = None
        self.listed: list[Tool] = []  # what a number after `use` or `info` refers to
        self.run_dir: Path | None = None
        self.code = 0
        self.check: updates.Check | None = None
        self.apply_settings()

    # -- starting and the prompt ------------------------------------------------------------------

    def start(self, quiet: bool = False, resource: Path | None = None, execute: str | None = None) -> int:
        """Run until exit. Commands from a file or -x end the program when input is not a terminal."""
        if resource and not resource.is_file():
            raise cli.UsageError(f"{resource} is not a file")
        if not quiet:
            self.do_banner("")
        self.history(load=True)
        self.check = cli.start_check({"updates": self.options["UPDATES"].value})
        if self.check:
            info("Checking for updates …")
            self.check.wait(cli.UPDATE_WAIT)
            self.announce()
        stop = False
        if resource:
            stop = self.feed(resource.read_text(encoding="utf-8").splitlines())
        if execute and not stop:
            stop = self.feed(execute.split(";"))
        while not stop:
            try:
                self.cmdloop()
                stop = True
            except KeyboardInterrupt:
                say()
                info("Interrupted. Type exit to leave.")
        self.history(load=False)
        return self.code

    def announce(self) -> None:
        """Tell what is new, once, as soon as the answer is there and no command is running."""
        if self.check and self.check.found and not self.check.announced:
            self.check.announced = True
            try:
                cli.offer_updates(self.check.found, {"updates": self.options["UPDATES"].value})
            except (EOFError, KeyboardInterrupt):
                say()
            except cli.EXPECTED as exc:
                bad(str(exc))

    def postcmd(self, stop: bool, line: str) -> bool:
        if not stop:
            self.announce()
        return stop

    def feed(self, lines: list[str]) -> bool:
        for line in (text.strip() for text in lines):
            if line and not line.startswith("#"):
                say(self.prompt_text() + line)
                if self.onecmd(line):
                    return True
        return False

    def prompt_text(self) -> str:
        where = f" tool({self.module.id})" if self.module else ""
        return f"argus{where} > "

    @property
    def prompt(self) -> str:  # type: ignore[override]
        name = "argus"
        if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
            # \001 and \002 tell readline that what lies between takes no room on the line.
            name = "\001\033[4m\002argus\001\033[0m\002"
            if self.module:
                return f"{name} tool(\001\033[31;1m\002{self.module.id}\001\033[0m\002) > "
            return f"{name} > "
        return self.prompt_text()

    @staticmethod
    def history(load: bool) -> None:
        try:
            import readline
        except ImportError:
            return
        path = settings.config_path().with_name("console_history")
        try:
            if load:
                readline.set_completer_delims(" \t\n,=")
                readline.set_history_length(1000)
                if path.exists():
                    readline.read_history_file(path)
            elif sys.stdin.isatty():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch(mode=0o600)
                readline.write_history_file(path)
        except OSError:
            pass

    # -- how a line is handled --------------------------------------------------------------------

    def parseline(self, line: str):
        name, arg, line = super().parseline(line)
        return (name.lower() if name else name), arg, line

    def onecmd(self, line: str) -> bool:
        try:
            return bool(super().onecmd(line))
        except cli.EXPECTED as exc:
            bad(str(exc))
        except SystemExit:  # argparse has already printed what was wrong
            pass
        except EOFError:
            bad("No answer was given.")
        except KeyboardInterrupt:
            proc.kill_active()
            say()
            warn("Stopped.")
        return False

    def emptyline(self) -> bool:
        return False  # the default repeats the last command, which could start a scan

    def default(self, line: str) -> bool:
        if line == "EOF":
            say()
            return True
        name = line.split()[0]
        near = difflib.get_close_matches(name.lower(), self.names(), 1, 0.6)
        bad(f"Unknown command: {name}." + (f" Did you mean {near[0]}?" if near else " Type help for the list."))
        return False

    def names(self) -> list[str]:
        return sorted({n[3:] for n in dir(self) if n.startswith("do_") and n != "do_EOF"})

    @staticmethod
    def words(arg: str) -> list[str]:
        try:
            return shlex.split(arg)
        except ValueError as exc:
            raise cli.UsageError(f"check the quotes: {exc}") from exc

    def find(self, name: str) -> Tool:
        if name.isdigit() and 0 < int(name) <= len(self.listed):
            return self.listed[int(name) - 1]
        name = name.lower().replace("_", "-")
        if name in self.by_id:
            return self.by_id[name]
        near = difflib.get_close_matches(name, self.by_id, 1, 0.5)
        raise cli.UsageError(f"there is no phase called {name}." + (f" Did you mean {near[0]}?" if near else " Try: show phases"))

    # -- options ----------------------------------------------------------------------------------

    def apply_settings(self) -> None:
        saved, value = self.saved, self.options
        for name, key in (("DYNAMIC", "dynamic"), ("ONLINE", "offline")):
            if key in saved:
                value[name].value = "yes" if saved[key] != (key == "offline") else "no"
        for name, key in (("SKIP", "disabled"), ("ENABLE", "enabled"), ("FORMATS", "formats")):
            if saved.get(key):
                value[name].value = ",".join(saved[key])
        for name, key in (("TIMEOUT", "timeout"), ("MIN_SDK", "min_sdk"), ("MOBSF_URL", "mobsf_url"), ("UPDATES", "updates")):
            if saved.get(key):
                value[name].value = str(saved[key])
        if limits := saved.get("phase_timeouts"):
            value["PHASE_TIMEOUT"].value = ",".join(f"{k}={v}" for k, v in limits.items())
        if seconds := (saved.get("options") or {}).get("dynamic_seconds"):
            value["DYNAMIC_SECONDS"].value = str(seconds)
        for name, key in settings.api_keys(saved).items():
            if f"{name.upper()}_KEY" in value:
                value[f"{name.upper()}_KEY"].value = key

    def option(self, name: str) -> tuple[str, Option]:
        name = name.upper().replace("-", "_")
        name = {"FILE": "TARGET", "APK": "TARGET", "IPA": "TARGET"}.get(name, name)
        if name not in self.options:
            near = difflib.get_close_matches(name, self.options, 1, 0.5)
            raise cli.UsageError(f"there is no option called {name}." + (f" Did you mean {near[0]}?" if near else " Try: show options"))
        return name, self.options[name]

    def checked(self, name: str, option: Option, value: str) -> str:
        """The value in its stored form, or a UsageError that says what is accepted."""
        kind = option.kind
        if kind == "bool":
            word = {"yes": "yes", "y": "yes", "true": "yes", "on": "yes", "1": "yes",
                    "no": "no", "n": "no", "false": "no", "off": "no", "0": "no"}.get(value.lower())
            if not word:
                raise cli.UsageError(f"{name} is yes or no")
            return word
        if kind == "number":
            if not value.isdigit() or int(value) < 1:
                raise cli.UsageError(f"{name} is a whole number above 0")
        elif kind == "phases":
            return ",".join(dict.fromkeys(self.find(p).id for p in re.split(r"[,\s]+", value) if p))
        elif kind == "timeouts":
            limits = RunConfig()
            for item in re.split(r"[,\s]+", value.strip(", ")):
                if "=" not in item:
                    raise cli.UsageError(f"{name}: write it as jadx=900")
                try:
                    wizard.apply_timeout(limits, item, set(self.by_id))
                except ValueError as exc:
                    raise cli.UsageError(f"{name}: {exc}") from exc
            return ",".join(f"{k}={v}" for k, v in limits.phase_timeouts.items())
        elif kind == "formats":
            words = {w for w in re.split(r"[,\s]+", value.lower()) if w}
            if not words or not words <= {*settings.FORMATS, "all", "none"}:
                raise cli.UsageError(f"{name} can hold html, json, sarif, all or none")
            return ",".join(sorted(words))
        elif "|" in kind and value.lower() not in kind.split("|"):
            raise cli.UsageError(f"{name} is one of {', '.join(kind.split('|'))}")
        elif "|" in kind:
            return value.lower()
        elif kind == "path":
            return str(Path(value).expanduser())
        return value

    def shown(self, option: Option) -> str:
        if option.kind == "secret":
            return "(set)" if option.value else ""
        return option.value

    def do_set(self, arg: str) -> None:
        """set <option> <value>: change an option. Without a value it shows the option; a key is then typed unseen.

        Example: set TARGET ~/apps/shop.apk
        """
        name, _, value = arg.strip().partition(" ")
        if not name:
            return self.do_show("options")
        name, option = self.option(name)
        value = value.strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        if not value:
            if option.kind != "secret":
                say(f"{name} => {self.shown(option)}")
                return None
            value = ask_secret(f"{name} (Enter to leave it as it is)")
            if not value:
                return None
        elif option.kind == "secret":
            self.forget_last_line()
        new = self.checked(name, option, value)
        if name in ("TARGET", "TYPE"):
            self.load_target(new if name == "TARGET" else self.options["TARGET"].value,
                             new if name == "TYPE" else self.options["TYPE"].value)
        option.value = new
        say(f"{name} => {self.shown(option)}")
        if name == "TARGET" and self.target:
            good(f"{self.target.platform}: {self.target.app_id or 'no app id'} {self.target.version}".rstrip())
        if name == "REDACT" and new == "no":
            warn("The next report will contain secrets in full.")
        if name == "UPLOAD" and new == "yes":
            warn("With ONLINE yes, the file itself may be sent to the services you have keys for.")
        return None

    do_setg = do_set

    @staticmethod
    def forget_last_line() -> None:
        """Keep a key typed on the command line out of the history file."""
        try:
            import readline
            if count := readline.get_current_history_length():
                readline.remove_history_item(count - 1)
        except (ImportError, ValueError):
            pass

    def load_target(self, path: str, kind: str) -> None:
        self.target = None
        if path:
            self.target = archive.inspect(path, None if kind == "auto" else kind)

    def do_unset(self, arg: str) -> None:
        """unset <option> [...]: put options back to their default. unset all does it for every option."""
        names = self.words(arg)
        if not names:
            raise cli.UsageError("name an option, or: unset all")
        fresh = options()
        for name in fresh if names == ["all"] else [self.option(n)[0] for n in names]:
            self.options[name].value = fresh[name].value
            if name == "TARGET":
                self.target = None
            if names != ["all"]:
                say(f"{name} => {self.shown(fresh[name])}")
        if names == ["all"]:
            good("Every option is back to its default.")

    def do_get(self, arg: str) -> None:
        """get <option>: show one option."""
        name, option = self.option(arg.strip() or "TARGET")
        say(f"{name} => {self.shown(option)}")

    def do_save(self, _arg: str) -> None:
        """save: keep the options, phase choices and API keys for next time. TARGET and AUTHORIZED are never saved."""
        config, data = self.namespace_and_settings()
        choices = {**data, "dynamic": config.dynamic, "offline": not config.online, "disabled": cli.split(config.skip),
                   "enabled": cli.split(config.enable), "formats": self.formats(), "timeout": config.timeout,
                   "phase_timeouts": {k: int(v) for k, v in (i.split("=") for i in config.phase_timeout)}}
        self.saved = {k: sorted(v) if isinstance(v, set) else v for k, v in choices.items() if v not in ({}, [], None, set())}
        good(f"Saved to {settings.save(self.saved)}")

    # -- phases -----------------------------------------------------------------------------------

    def do_enable(self, arg: str) -> None:
        """enable <phase> [...]: switch phases on, including the advanced ones that are off by default."""
        self.switch(arg, on=True)

    def do_disable(self, arg: str) -> None:
        """disable <phase> [...]: leave phases out of the next runs."""
        self.switch(arg, on=False)

    def switch(self, arg: str, on: bool) -> None:
        chosen = [self.find(n) for n in re.split(r"[,\s]+", arg) if n]
        if not chosen:
            raise cli.UsageError("name a phase, for example: enable ghidra")
        skip, enable = self.options["SKIP"], self.options["ENABLE"]
        skipped, enabled = list(filter(None, skip.value.split(","))), list(filter(None, enable.value.split(",")))
        for tool in chosen:
            skipped = [i for i in skipped if i != tool.id]
            enabled = [i for i in enabled if i != tool.id]
            if on and tool.opt_in:
                enabled.append(tool.id)
            elif not on and not tool.opt_in:
                skipped.append(tool.id)
            (good if on else info)(f"{tool.name} is {'on' if on else 'off'}")
            if on and not tool.is_installed():
                warn(f"{tool.name} is not installed. Install it with: {tool.install_hint().removeprefix('argus ')}")
        skip.value, enable.value = ",".join(skipped), ",".join(enabled)

    def do_use(self, arg: str) -> None:
        """use <phase or number>: work with one phase. run then runs only that one, plus what it depends on."""
        if not arg.strip():
            raise cli.UsageError("name a phase or its number in the last list, for example: use jadx")
        self.module = self.find(arg.strip())
        info(f"Using {self.module.name}. run starts only this phase; back leaves it.")
        if not self.module.is_installed():
            warn(f"It is not installed. Install it with: {self.module.install_hint().removeprefix('argus ')}")

    def do_back(self, _arg: str) -> None:
        """back: stop working with a single phase."""
        self.module = None

    def do_info(self, arg: str) -> None:
        """info [phase or number]: what a phase does, its license and what it needs."""
        if not arg.strip() and not self.module:
            raise cli.UsageError("name a phase, for example: info frida")
        tool = self.find(arg.strip()) if arg.strip() else self.module
        rows = [
            ("Name", tool.name), ("Phase", tool.id), ("Platform", ", ".join(tool.platforms)), ("Group", tool.tier),
            ("License", tool.license + (" (commercial)" if tool.commercial else "")),
            ("Time limit", f"{self.limit(tool)} seconds"), ("Installed", tool.version() or "yes" if tool.is_installed()
                                                            else f"no; {tool.install_hint().removeprefix('argus ')}"),
            ("Needs", ", ".join(self.requirements(tool)) or "nothing else"), ("Website", tool.url or "built into Argus"),
        ]
        say()
        for label, value in rows:
            say(f"{label:>12}: {value}")
        say(f"\n  {tool.summary}\n")

    def limit(self, tool: Tool) -> int:
        own = dict(i.split("=") for i in self.options["PHASE_TIMEOUT"].value.split(",") if i)
        return int(own.get(tool.id) or self.options["TIMEOUT"].value or tool.timeout)

    @staticmethod
    def requirements(tool: Tool) -> list[str]:
        return [text for text, on in (
            ("DYNAMIC yes and a device", tool.kind == "dynamic"), ("ONLINE yes", tool.network),
            (f"{tool.api_key.upper()}_KEY", tool.api_key), (f"enable {tool.id}", tool.opt_in),
            (f"the {' and '.join(tool.needs)} phase", tool.needs)) if on]

    def do_search(self, arg: str) -> None:
        """search <words>: find phases. Narrow it with platform:, tier: or license:, such as search platform:ios frida."""
        words = self.words(arg.lower())
        if not words:
            raise cli.UsageError("search for what? For example: search secrets")
        fields = {"platform": lambda t: " ".join(t.platforms), "tier": lambda t: t.tier, "license": lambda t: t.license.lower(),
                  "name": lambda t: f"{t.id} {t.name}".lower()}

        def matches(tool: Tool) -> bool:
            for word in words:
                field, sep, value = word.partition(":")
                if sep and field not in fields:
                    raise cli.UsageError(f"search knows {', '.join(f + ':' for f in fields)} not {field}:")
                text = fields[field](tool) if sep else f"{tool.id} {tool.name} {tool.summary} {tool.tier}".lower()
                if (value if sep else word) not in text:
                    return False
            return True

        self.table([t for t in self.tools if matches(t)], "Matching phases")

    def plan(self, tool: Tool) -> str:
        """Whether a phase would run with the options as they are."""
        value = self.options
        if tool.id in value["SKIP"].value.split(","):
            return "off"
        if value["ONLY"].value and tool.id not in value["ONLY"].value.split(","):
            return "off (ONLY)"
        if tool.opt_in and tool.id not in f"{value['ENABLE'].value},{value['ONLY'].value}".split(","):
            return "off (advanced)"
        if self.target and self.target.platform not in tool.platforms:
            return f"{'/'.join(tool.platforms)} only"
        if tool.kind == "dynamic" and not yes(value["DYNAMIC"].value):
            return "needs DYNAMIC"
        if tool.network and not yes(value["ONLINE"].value):
            return "needs ONLINE"
        if tool.api_key and not value[f"{tool.api_key.upper()}_KEY"].value:
            return "needs a key"
        return "on" if tool.is_installed() else "not installed"

    def table(self, tools: list[Tool], title: str) -> None:
        if not tools:
            info("Nothing matches.")
            return
        self.listed = tools
        self.heading(title)
        say(f"   {'#':>2}  {'Phase':<16}{'Platform':<13}{'State':<16}Description")
        say(f"   {'-':>2}  {'-----':<16}{'--------':<13}{'-----':<16}-----------")
        for number, tool in enumerate(tools, 1):
            state = self.plan(tool)
            platforms = "any" if len(tool.platforms) > 1 else tool.platforms[0]
            say(f"   {number:>2}  {tool.id:<16}{platforms:<13}"
                f"{paint(f'{state:<16}', 'green' if state == 'on' else 'dim')}{tool.summary}")
        say("\n   Use a number or a name, for example: info 1, use 1, enable 1\n")

    # -- showing things ---------------------------------------------------------------------------

    @staticmethod
    def heading(text: str) -> None:
        say(f"\n{text}\n{'=' * len(text)}\n")

    def do_show(self, arg: str) -> None:
        """show options | phases | advanced | keys | findings | loot | report: list things. show alone shows the options."""
        what, _, rest = (arg.strip().lower() or "options").partition(" ")
        if what in ("options", "keys"):
            self.show_options(what == "keys")
        elif what in ("phases", "modules", "tools", "all"):
            self.table(self.tools, "Phases")
        elif what == "advanced":
            self.table([t for t in self.tools if t.opt_in], "Advanced phases")
        elif what == "findings":
            self.do_findings(rest)
        elif what == "loot":
            self.do_loot(rest)
        elif what in ("report", "reports"):
            self.do_report("")
        else:
            raise cli.UsageError("show can list options, phases, advanced, keys, findings, loot and report")

    def show_options(self, keys: bool) -> None:
        self.heading("API keys" if keys else f"Options{f' for {self.module.name}' if self.module else ''}")
        rows = [(n, o) for n, o in self.options.items() if (o.kind == "secret") == keys]
        width = min(max([15, *(len(self.shown(o)) for _, o in rows)]), 44)
        say(f"   {'Name':<17}{'Current setting':<{width + 2}}{'Required':<10}Description")
        say(f"   {'----':<17}{'---------------':<{width + 2}}{'--------':<10}-----------")
        for name, option in rows:
            say(f"   {name:<17}{self.shown(option):<{width + 2}}{'yes' if option.required else 'no':<10}{option.help}")
        say("\n   Change one with: set NAME value" + ("" if keys else ". API keys: show keys") + "\n")

    def do_options(self, _arg: str) -> None:
        """options: the same as show options."""
        self.show_options(False)

    def state(self) -> dict:
        if not self.run_dir:
            raise cli.UsageError("nothing has been scanned yet. Type run, or open an older result with: load <folder>")
        try:
            return json.loads((self.run_dir / "state.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise cli.UsageError(f"{self.run_dir} has no readable results: {exc}") from exc

    def results(self) -> tuple[list[dict], list[identify.Item]]:
        """The findings and extracted values of the last run, put together as the report does it."""
        phases = [PhaseResult.from_dict(p) for p in self.state()["phases"]]
        items = report.extracted(phases)
        return report.combine([f for p in phases for f in p.findings], items), items

    def do_loot(self, arg: str) -> None:
        """loot [category] [words]: passwords, keys, tokens, names, addresses and other values taken from the app.

        loot alone counts them. loot api-key lists one category, loot all lists everything, and loot all maps searches.
        """
        items = self.results()[1]
        if not items:
            return info("Nothing was extracted. The phases secrets and extract collect these values.")
        wanted, _, words = arg.strip().lower().partition(" ")
        if not wanted:
            self.heading("Extracted data")
            for c in identify.listing(items):
                first = sum(i.interesting for i in items if i.category == c["id"])
                say(f"   {c['id']:<17}{c['count']:>5}  {c['name']}{f' ({first} worth a look first)' if first else ''}")
            return say("\n   List one with: loot <category>\n")
        if wanted != "all" and wanted not in identify.CATEGORIES:
            raise cli.UsageError(f"there is no category {wanted}. Choose from: all, {', '.join(identify.CATEGORIES)}")
        shown = [i for i in items if wanted in ("all", i.category) and words in " ".join(
            (i.value, i.name, i.provider, i.service, *i.locations)).lower()]
        for category, name in identify.CATEGORIES.items():
            group = [i for i in shown if i.category == category]
            if group:
                self.heading(f"{name} ({len(group)})")
            for i in group:
                about = " ".join(filter(None, (i.provider, i.service, f"stored as {i.name}" if i.name else "")))
                say(f"   {mark('good') if i.interesting else '   '} {clean(i.value)[:110]}")
                for line in (f"{clean(about)} ({i.confidence})" if about else "", clean(locations(i.locations, 3)), i.why):
                    if line:
                        say(f"         {paint(line, 'dim')}")
        return info("Nothing matches.") if not shown else say()

    def do_findings(self, arg: str) -> None:
        """findings [severity] [phase] [number]: the results of the last run, worst first.

        findings high shows high and worse. findings jadx shows one phase. findings 3 shows everything about number 3.
        """
        level, only, number = "info", None, 0
        for word in self.words(arg.lower()):
            if word in SEVERITIES:
                level = word
            elif word.isdigit():
                number = int(word)
            else:
                only = self.find(word).id
        found = self.results()[0]
        numbered = list(enumerate(found, 1))
        if number:
            if number > len(found):
                raise cli.UsageError(f"there are {len(found)} findings")
            return self.one_finding(numbered[number - 1][1])
        chosen = [(n, f) for n, f in numbered
                  if SEVERITIES.index(f["severity"]) <= SEVERITIES.index(level) and (only is None or only in f["tools"])]
        if not chosen:
            info("No findings match.")
            return None
        self.heading("Findings")
        say(f"   {'#':>3}  {'Severity':<10}{'Phase':<13}{'Finding':<52}Where")
        say(f"   {'-':>3}  {'--------':<10}{'-----':<13}{'-------':<52}-----")
        for n, f in chosen:
            title, where = clean(f["title"]), clean(f["location"])
            say(f"   {n:>3}  {paint(f'''{f['severity']:<10}''', SEVERITY_COLOUR[f['severity']])}{f['tool']:<13}"
                f"{title if len(title) < 51 else title[:48] + '...':<52}{where if len(where) < 41 else where[:38] + '...'}")
        say("\n   Everything about one of them: findings <number>\n")
        return None

    @staticmethod
    def one_finding(f: dict) -> None:
        say(f"\n   {paint(f['severity'].upper(), SEVERITY_COLOUR[f['severity']])}  {clean(f['title'])}\n")
        for label, text in (("Phases", ", ".join(f["tools"])), ("Meaning", f.get("impact")), ("Details", f["description"]), ("Where", f["location"]),
                            ("Evidence", f["evidence"]), ("Fix", f["recommendation"]), ("OWASP", owasp.name(f["owasp"])),
                            ("MASVS", f["masvs"]), ("CWE", f["cwe"])):
            if text:
                room = max(shutil.get_terminal_size((100, 24)).columns - 15, 30)
                say(f"{label:>12}: " + f"\n{'':14}".join(textwrap.wrap(clean(text), room, break_on_hyphens=False)))
        say()

    def do_report(self, _arg: str) -> None:
        """report: where the reports of the last run are."""
        if not self.run_dir:
            self.state()
        for path in sorted(self.run_dir.glob("report.*")):
            good(str(path))

    def do_load(self, arg: str) -> None:
        """load <folder>: open the results of an earlier run, for findings and report."""
        folder = Path(" ".join(self.words(arg)) or ".").expanduser()
        if not (folder / "state.json").is_file():
            raise cli.UsageError(f"{folder} is not a results folder")
        self.run_dir = folder.resolve()
        good(f"Loaded {len(self.state()['phases'])} phases from {self.run_dir}")

    # -- running ----------------------------------------------------------------------------------

    def formats(self) -> list[str]:
        words = set(self.options["FORMATS"].value.split(","))
        return [f for f in settings.FORMATS if f == "md" or "all" in words or f in words]

    def namespace_and_settings(self):
        """The options as `argus scan` would receive them, and the settings it would have read."""
        value = {n: o.value for n, o in self.options.items()}
        args = cli.parser().parse_args(["scan", "--non-interactive", "--fail-on", value["FAIL_ON"], "--type", value["TYPE"]])
        args.file, args.authorized = value["TARGET"], yes(value["AUTHORIZED"])
        args.dynamic, args.device = yes(value["DYNAMIC"]), value["DEVICE"] or None
        args.online, args.offline, args.allow_upload = yes(value["ONLINE"]), not yes(value["ONLINE"]), yes(value["UPLOAD"])
        only = ",".join([*self.module.needs, self.module.id]) if self.module else value["ONLY"]
        args.skip, args.enable, args.only = [value["SKIP"]], [value["ENABLE"]], [only]
        args.timeout = int(value["TIMEOUT"]) if value["TIMEOUT"] else None
        args.phase_timeout = [i for i in value["PHASE_TIMEOUT"].split(",") if i]
        args.format = [",".join(self.formats())]
        args.output = Path(value["OUTPUT"]) if value["OUTPUT"] else None
        args.no_redact = not yes(value["REDACT"])
        keys = {n: value[f"{n.upper()}_KEY"] for n in settings.API_KEYS if value[f"{n.upper()}_KEY"]}
        saved = {"external_tools": self.saved.get("external_tools"), "min_sdk": int(value["MIN_SDK"]),
                 "mobsf_url": value["MOBSF_URL"], "api_keys": keys,
                 "updates": value["UPDATES"], "options": {**(self.saved.get("options") or {}), "dynamic_seconds": int(value["DYNAMIC_SECONDS"])}}
        return args, {k: v for k, v in saved.items() if v}

    def do_check(self, _arg: str) -> None:
        """check: look at the target, the device and the phases without scanning anything."""
        self.need_target()
        good(f"Target: {self.target.app_id or self.target.path.name} ({self.target.platform}, {self.target.size_bytes:,} bytes)")
        (good if yes(self.options["AUTHORIZED"].value) else warn)(
            "Authorization: confirmed" if yes(self.options["AUTHORIZED"].value) else "Authorization: not confirmed; run will ask")
        if yes(self.options["DYNAMIC"].value):
            config = RunConfig()
            note = devices.confirm(self.target.platform, config, self.options["DEVICE"].value or None)
            (good if config.device else bad)(f"Device: {note}")
        chosen = [self.module] if self.module else self.tools
        ready = [t for t in chosen if self.plan(t) == "on" or (self.module and t.is_installed())]
        missing = [t.id for t in chosen if self.plan(t) == "not installed"]
        info(f"{len(ready)} phases will run, for at most {sum(map(self.limit, ready)) // 60} minutes")
        if missing:
            warn(f"Not installed, so skipped: {', '.join(missing)}")

    def need_target(self) -> None:
        if not self.target:
            raise cli.UsageError("TARGET is not set. For example: set TARGET app.apk")

    def do_run(self, arg: str) -> None:
        """run: scan the target with the current options. Inside use, only that phase. Ctrl+C stops and keeps what is done.

        run -r <folder> continues an interrupted scan.
        """
        words = self.words(arg)
        self.need_target()
        if words and (len(words) != 2 or words[0] != "-r"):
            raise cli.UsageError("run takes no words, except: run -r <folder>")
        if not yes(self.options["AUTHORIZED"].value):
            try:
                wizard.ask_authorization()
            except wizard.Declined:
                warn("Stopped. Nothing was run and nothing was written.")
                return
            self.options["AUTHORIZED"].value = "yes"
        args, saved = self.namespace_and_settings()
        args.resume = Path(words[1]).expanduser() if words else None
        self.code = cli.cmd_scan(args, saved)
        self.run_dir = args.run_dir
        info("Read the results here with: findings")

    do_scan = do_run

    def do_wizard(self, _arg: str) -> None:
        """wizard: answer questions step by step instead of setting options."""
        args = cli.parser().parse_args(["scan"])
        self.code = cli.cmd_scan(args)
        self.run_dir = getattr(args, "run_dir", None) or self.run_dir

    def do_resource(self, arg: str) -> bool:
        """resource <file>: run the commands in a file, one on each line. Lines that start with # are ignored."""
        path = Path(" ".join(self.words(arg))).expanduser()
        if not path.is_file():
            raise cli.UsageError(f"{path} is not a file")
        return self.feed(path.read_text(encoding="utf-8").splitlines())

    # -- the other argus commands -----------------------------------------------------------------

    def passed_on(self, command: str, arg: str) -> None:
        words = self.words(arg)
        if command == "patch" and yes(self.options["AUTHORIZED"].value):
            words.append("--authorized")
        cli.dispatch(cli.parser().parse_args([command, *words]))

    def do_versions(self, arg: str) -> None:
        """versions [--offline]: compare installed tools with their latest release."""
        self.passed_on("versions", arg)

    def do_update(self, arg: str) -> None:
        """update [names] [--check]: look for new releases of MobSF, every tool and Argus, and install them if you agree."""
        self.passed_on("update", arg)

    def do_doctor(self, arg: str) -> None:
        """doctor [--fix]: find missing or broken dependencies, say how to fix them, and repair broken tools."""
        self.passed_on("doctor", arg)

    def do_install(self, arg: str) -> None:
        """install [names] [--update]: install tools or groups: core, docker, dynamic, advanced, all."""
        self.passed_on("install", arg)

    def do_device(self, arg: str) -> None:
        """device status | setup [--drozer] | stop: prepare a rooted Android test device."""
        self.passed_on("device", arg or "status")

    def do_mobsf(self, arg: str) -> None:
        """mobsf start | stop | status: run a private MobSF server in Docker."""
        self.passed_on("mobsf", arg or "status")
        self.saved = settings.load()
        if (key := settings.api_keys(self.saved).get("mobsf")) and self.saved.get("mobsf_url"):
            self.options["MOBSF_KEY"].value, self.options["MOBSF_URL"].value = key, self.saved["mobsf_url"]

    def do_patch(self, arg: str) -> None:
        """patch [file] [--gadget] [--debuggable] [-o FILE]: make a signed test copy without certificate pinning."""
        if not arg.strip() or arg.strip().startswith("-"):
            self.need_target()
            arg = f"{shlex.quote(str(self.target.path))} {arg}"
        self.passed_on("patch", arg)

    # -- the rest ---------------------------------------------------------------------------------

    def do_banner(self, _arg: str) -> None:
        """banner: show the start screen."""
        count = {tier: sum(t.tier == tier for t in self.tools) for tier in {t.tier for t in self.tools}}
        ready = sum(t.is_installed() for t in self.tools)
        say(paint(EYE, "blue"))
        rows = (f"argus v{__version__}",
                f"{len(self.tools)} phases - {count.get('builtin', 0)} built in - {ready} ready to use",
                f"{count.get('static', 0)} static - {count.get('dynamic', 0)} on a device - {count.get('network', 0)} online"
                f" - {count.get('advanced', 0)} advanced")
        for i, row in enumerate(rows):
            say(f"{'       =[' if not i else '+ -- --=['} {paint(f'{row:<51}', 'yellow') if not i else f'{row:<51}'}]")
        say(f"\n{paint('Test only apps you are authorized to test.', 'bold')}")
        say(f"Argus tip: {random.choice(TIPS)}\n")

    def do_version(self, _arg: str) -> None:
        """version: which Argus this is."""
        say(f"argus {__version__}")

    def do_clear(self, _arg: str) -> None:
        """clear: empty the screen."""
        if sys.stdout.isatty():
            say("\033[H\033[2J")

    def do_exit(self, _arg: str) -> bool:
        """exit: leave Argus."""
        return True

    do_quit = do_exit

    def do_help(self, arg: str) -> None:
        """help [command]: list the commands, or explain one."""
        name = arg.strip().lower()
        if name:
            method = getattr(self, f"do_{name}", None)
            if not method or not name.isidentifier():
                raise cli.UsageError(f"there is no command called {name}")
            say("\n" + "\n".join("  " + line.strip() for line in method.__doc__.strip().splitlines()) + "\n")
            return
        for title, names in (
            ("Scanning", "set unset get save check run wizard"), ("Phases", "show search use back info enable disable"),
            ("Results", "findings loot report load"), ("Tools and devices", "install update versions doctor device mobsf patch"),
            ("Console", "help banner resource version clear exit"),
        ):
            self.heading(title)
            for item in names.split():
                usage, _, text = getattr(self, f"do_{item}").__doc__.strip().splitlines()[0].partition(": ")
                say(f"   {item:<12}{text[:1].upper()}{text[1:]}")
        say("\n   help <command> explains one. To start: set TARGET app.apk, then run\n")

    # -- completion -------------------------------------------------------------------------------

    def completenames(self, text: str, *_ignored) -> list[str]:
        return [n for n in self.names() if n.startswith(text.lower())]

    def complete_help(self, text: str, *_ignored) -> list[str]:
        return self.completenames(text)

    def complete_use(self, text: str, *_ignored) -> list[str]:
        return [i for i in self.by_id if i.startswith(text.lower())]

    complete_info = complete_enable = complete_disable = complete_use

    def complete_show(self, text: str, *_ignored) -> list[str]:
        return [w for w in ("options", "phases", "advanced", "keys", "findings", "loot", "report") if w.startswith(text.lower())]

    def complete_findings(self, text: str, *_ignored) -> list[str]:
        return [w for w in (*SEVERITIES, *self.by_id) if w.startswith(text.lower())]

    def complete_loot(self, text: str, *_ignored) -> list[str]:
        return [c for c in ("all", *identify.CATEGORIES) if c.startswith(text.lower())]

    def complete_unset(self, text: str, *_ignored) -> list[str]:
        return [n for n in self.options if n.startswith(text.upper())]

    complete_get = complete_unset

    def complete_set(self, text: str, line: str, begin: int, _end: int) -> list[str]:
        before = line[:begin].split()
        if len(before) < 2:
            return self.complete_unset(text)
        option = self.options.get(before[1].upper())
        if not option:
            return []
        if option.kind == "path":
            return self.paths(text)
        if option.kind in ("phases", "timeouts"):
            return self.complete_use(text)
        words = {"bool": ("yes", "no"), "formats": ("all", "html", "json", "sarif", "none")}.get(option.kind)
        return [w for w in words or (option.kind.split("|") if "|" in option.kind else ()) if w.startswith(text.lower())]

    complete_setg = complete_set

    @staticmethod
    def paths(text: str, *_ignored) -> list[str]:
        found = glob.glob(glob.escape(os.path.expanduser(text)) + "*")
        return sorted(p + "/" if os.path.isdir(p) else p for p in found)

    complete_load = complete_resource = complete_patch = paths


def clean(text: str) -> str:
    """Findings quote the app, which could contain codes that take over the terminal."""
    return "".join(c if c.isprintable() else " " for c in text)
