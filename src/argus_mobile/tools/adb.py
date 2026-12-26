"""The confirmed Android device."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .. import proc
from ..model import RunConfig, Target, ToolError, ToolTimeout


class Device:
    def __init__(self, config: RunConfig, package: str = ""):
        self.argv = [proc.which("adb") or "adb", "-s", str(config.device)]
        # Package names come from the app under test and end up in a shell on the device.
        if package and not re.fullmatch(r"[A-Za-z][\w]*(\.[A-Za-z]\w*)+", package):
            raise ToolError("the app's package name is not valid")
        self.package = package

    @classmethod
    def of(cls, target: Target, config: RunConfig) -> "Device":
        return cls(config, target.app_id)

    def adb(self, *args: str, timeout: float = 30) -> str:
        return proc.run([*self.argv, *args], timeout)

    def shell(self, command: str, timeout: float = 30) -> str:
        """Best effort. adb of old devices does not pass exit codes on."""
        return proc.quick([*self.argv, "shell", command], timeout)

    def as_root(self, command: str) -> str | None:
        """The same command wrapped so that it runs as root, or None without root."""
        if "uid=0" in self.shell("id"):
            return command
        if "uid=0" in self.shell("su -c id"):
            return "su -c '" + command.replace("'", "'\\''") + "'"
        return None

    def installed(self) -> bool:
        return "package:" in self.shell(f"pm path {self.package}")

    def launch(self) -> None:
        self.shell(f"monkey -p {self.package} -c android.intent.category.LAUNCHER 1")

    def save_output(self, command: str, dest: Path, timeout: float, limit: int) -> None:
        """Copy the raw output of a command to a file, stopping at ``limit`` bytes."""
        with subprocess.Popen([*self.argv, "exec-out", command], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, start_new_session=True) as child:
            proc.track(child)
            deadline = proc.Deadline(timeout)
            try:
                with dest.open("wb") as out:
                    while out.tell() < limit and (chunk := child.stdout.read(1 << 16)):
                        out.write(chunk)
                        _ = deadline.left
            except ToolTimeout:
                raise ToolTimeout("the device stopped answering") from None
            finally:
                proc.untrack(child)
