"""Terminal output and questions."""

from __future__ import annotations

import getpass
import os
import sys

from .model import PhaseResult, Status

COLOURS = {"red": "31", "green": "32", "yellow": "33", "blue": "36", "dim": "2", "bold": "1"}
STATUS_COLOUR = {Status.SUCCESS: "green", Status.FAILED: "red", Status.TIMEOUT: "yellow",
                 Status.SKIPPED: "dim", Status.DISABLED: "dim"}
SEVERITY_COLOUR = {"critical": "red", "high": "red", "medium": "yellow", "low": "blue", "info": "dim"}


def paint(text: str, *names: str) -> str:
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return text
    return f"\033[{';'.join(COLOURS[n] for n in names)}m{text}\033[0m"


def at_terminal() -> bool:
    """Whether a person can read and answer."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def say(text: str = "") -> None:
    print(text, flush=True)


# Every line of progress starts with one of these, so a log can be read, or searched, at a glance.
MARKS = {"info": ("[*]", "blue"), "good": ("[+]", "green"), "bad": ("[-]", "red"), "warn": ("[!]", "yellow")}
STATUS_MARK = {Status.SUCCESS: "good", Status.FAILED: "bad", Status.TIMEOUT: "warn",
               Status.SKIPPED: "info", Status.DISABLED: "info"}


def mark(kind: str) -> str:
    sign, colour = MARKS[kind]
    return paint(sign, colour, "bold")


def info(text: str) -> None:
    say(f"{mark('info')} {text}")


def good(text: str) -> None:
    say(f"{mark('good')} {text}")


def bad(text: str) -> None:
    say(f"{mark('bad')} {text}")


def warn(text: str) -> None:
    say(f"{mark('warn')} {text}")


def ask(question: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    answer = input(f"{paint('[?]', 'blue', 'bold')} {question}{paint(suffix, 'dim')}: ").strip()
    return answer or default


def ask_secret(question: str) -> str:
    return getpass.getpass(f"[?] {question}: ").strip()


def yes_no(question: str, default: bool = False) -> bool:
    while True:
        answer = ask(f"{question} (yes/no)", "yes" if default else "no").lower()
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        say("  Please answer yes or no.")


def phase_line(result: PhaseResult) -> str:
    label = paint(f"{result.status.value:<8}", STATUS_COLOUR[result.status])
    count = len(result.findings)
    detail = result.reason or (f"{count} finding{'s' * (count != 1)}" if count else "no findings")
    if len(detail) > 110:
        detail = detail[:107] + "..."
    took = f"{result.duration_s:>6.1f}s" if result.duration_s else " " * 7
    return f"{mark(STATUS_MARK[result.status])} {label} {result.name:<26} {took}  {paint(detail, 'dim') if result.reason else detail}"
