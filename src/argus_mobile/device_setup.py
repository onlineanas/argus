"""`argus device`: put the Frida server and the Drozer agent on a rooted Android test device."""

from __future__ import annotations

import lzma
import shutil
import tempfile
from pathlib import Path

from . import devices, installer, proc
from .model import RunConfig, ToolError
from .tools.adb import Device
from .ui import say

SERVER = "/data/local/tmp/argus-frida-server"
ARCHITECTURES = {"arm64-v8a": "arm64", "armeabi-v7a": "arm", "armeabi": "arm", "x86_64": "x86_64", "x86": "x86"}


def _device(serial: str | None) -> tuple[Device | None, str]:
    found, note = devices.android(serial)
    return (Device(RunConfig(device=found)) if found else None), note


def status(serial: str | None = None) -> bool:
    device, note = _device(serial)
    say(f"Android: {note}")
    say(f"iOS: {devices.ios(serial)[1]}")
    if device:
        say(f"Frida server: {'running' if _answers(device) else 'not running; start it with: argus device setup'}")
    return device is not None


def _answers(device: Device) -> bool:
    return bool(device.shell("pidof argus-frida-server").strip())


def setup(serial: str | None = None, drozer: bool = False) -> bool:
    device, note = _device(serial)
    say(note)
    if not device:
        return False
    frida = proc.which("frida")
    if not frida:
        raise ToolError("Frida is not installed; run: argus install frida")
    start = device.as_root(f"{SERVER} -D")
    if not start:
        raise ToolError("starting the Frida server needs root on the device. Without root, put Frida into the app: argus patch --gadget")
    # The server on the device has to match the version on this machine.
    version = proc.quick([frida, "--version"]).strip()
    abi = device.shell("getprop ro.product.cpu.abi").strip()
    if abi not in ARCHITECTURES:
        raise ToolError(f"Frida has no server for this device's processor ({abi or 'unknown'})")
    server = download_frida(version, f"server-{version}-android-{ARCHITECTURES[abi]}")
    if _answers(device):
        device.shell(device.as_root("kill $(pidof argus-frida-server)") or "")
    device.adb("push", str(server), SERVER, timeout=300)
    device.shell(f"chmod 755 {SERVER}")
    device.shell(start, 20)
    if not _answers(device):
        raise ToolError("the Frida server did not stay running on the device; look at: adb logcat -s frida")
    say(f"Frida server {version} is running. Stop it with: argus device stop")
    if drozer:
        tag, _ = installer.github("WithSecureLabs/drozer-agent")
        apk = installer.fetch_file(f"{installer.GITHUB}/WithSecureLabs/drozer-agent/releases/download/{tag}/drozer-agent.apk", "drozer-agent.apk")
        device.adb("install", "-r", "-g", str(apk), timeout=300)
        say("The Drozer agent is installed. Open it on the device and switch on Embedded Server.")
    return True


def stop(serial: str | None = None) -> bool:
    device, note = _device(serial)
    if not device:
        say(note)
        return False
    device.shell(device.as_root(f"kill $(pidof argus-frida-server); rm -f {SERVER}") or "")
    say("The Frida server is stopped and removed from the device.")
    return True


def download_frida(version: str, name: str) -> Path:
    """One of Frida's compressed release files, unpacked and kept for next time."""
    path = installer.opt("frida-device") / f"frida-{name}"
    if path.exists():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        packed = installer.download(f"{installer.GITHUB}/frida/frida/releases/download/{version}/frida-{name}.xz", Path(tmp) / "x")
        plain = Path(tmp) / "plain"
        with lzma.open(packed) as source, plain.open("wb") as dest:
            shutil.copyfileobj(source, dest)
        plain.rename(path)
    return path
