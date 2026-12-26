"""Confirm there is a usable test device before any dynamic phase may start."""

from __future__ import annotations

import re

from . import proc
from .model import RunConfig


def android(serial: str | None = None) -> tuple[str | None, str]:
    """Return (serial, explanation). The serial is None unless the device is rooted or an emulator."""
    adb = proc.which("adb")
    if not adb:
        return None, "adb is not installed (apt install adb)"
    lines = proc.quick([adb, "devices"], 20).splitlines()
    states = dict(m.groups() for ln in lines if (m := re.match(r"(\S+)\t(\S+)$", ln)))
    ready = [s for s, state in states.items() if state == "device"]
    if serial:
        if serial not in states:
            return None, f"device {serial} is not connected"
        if serial not in ready:
            return None, f"device {serial} is {states[serial]}"
    elif not ready:
        waiting = ", ".join(f"{s} is {state}" for s, state in states.items())
        return None, f"no Android device is ready ({waiting})" if waiting else "no Android device is connected"
    elif len(ready) > 1:
        return None, f"several devices are connected; choose one with --device ({', '.join(ready)})"
    serial = serial or ready[0]
    shell = [adb, "-s", serial, "shell"]
    if "uid=0" in proc.quick([*shell, "id"]) or "uid=0" in proc.quick([*shell, "su", "-c", "id"]):
        return serial, f"{serial}, rooted"
    if "1" in (proc.quick([*shell, "getprop", "ro.kernel.qemu"]).strip(),
               proc.quick([*shell, "getprop", "ro.boot.qemu"]).strip()):
        return serial, f"{serial}, emulator without root"
    return None, f"{serial} is connected but is neither rooted nor an emulator; if it is a development build, try: adb root"


def ios(udid: str | None = None) -> tuple[str | None, str]:
    """A jailbroken device is one whose Frida server answers over USB."""
    frida_ps = proc.which("frida-ps")
    if not frida_ps:
        return None, "frida-tools is not installed (argus install frida)"
    listing = proc.quick([proc.which("frida-ls-devices") or "frida-ls-devices"], 20)
    # Android devices are listed as "usb" too; only an iOS identifier has this form.
    usb = [ln.split()[0] for ln in listing.splitlines()
           if re.match(r"([0-9a-f]{40}|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16})\s+usb\s", ln)]
    if udid and udid not in usb:
        return None, f"device {udid} is not connected"
    if not udid and len(usb) != 1:
        return None, "no iOS device is connected over USB" if not usb else (
            f"several devices are connected; choose one with --device ({', '.join(usb)})")
    udid = udid or usb[0]
    if re.search(r"^\s*\d+\s+\S", proc.quick([frida_ps, "-D", udid], 20), re.M):
        return udid, f"{udid}, Frida server is running"
    return None, f"{udid} is connected but no Frida server answers; it must be jailbroken with Frida installed"


def confirm(platform: str, config: RunConfig, wanted: str | None = None) -> str:
    """Set config.device if a device passes, and return what was found."""
    if platform not in ("android", "ios"):
        return "dynamic analysis needs an APK or IPA"
    config.device, note = (android if platform == "android" else ios)(wanted)
    if not config.device:
        config.options["device_error"] = note
    return note
