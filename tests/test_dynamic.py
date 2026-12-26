"""Device phases against a pretend adb. The real thing was tried on Android 9; see docs/TESTING.md."""

import io
import json
import os
import sys
import tarfile
from pathlib import Path

import pytest

from argus_mobile import archive, device_setup, devices, patch
from argus_mobile.manager import PhaseManager
from argus_mobile.model import RunConfig, Status, ToolError
from argus_mobile.tools import dynamic
from argus_mobile.tools.adb import Device

ADB = r"""
state = pathlib.Path(os.environ['ARGUS_HOME']) / 'adb.json'
data = json.loads(state.read_text())
data['calls'].append(args); state.write_text(json.dumps(data))
if args == ['devices']:
    print('List of devices attached'); [print(f'{s}\t{v}') for s, v in data['devices'].items()]; sys.exit()
rest = args[2:]
line = ' '.join(rest)
for pattern, answer in data['answers']:
    if pattern in line:
        if answer.startswith('FILE:'): sys.stdout.buffer.write(open(answer[5:], 'rb').read())
        else: print(answer)
        sys.exit()
"""


@pytest.fixture
def adb(fake):
    """A pretend device. ``adb(answers)`` sets what it says; ``adb.calls()`` is what it was asked."""
    fake("adb", ADB)
    state = Path(os.environ["ARGUS_HOME"]) / "adb.json"

    def answer(answers=(), found=None):
        state.write_text(json.dumps({"calls": [], "devices": found if found is not None else {"emu1": "device"}, "answers": list(answers)}))

    answer.calls = lambda: [" ".join(c) for c in json.loads(state.read_text())["calls"]]
    answer()
    return answer


INSTALLED = ("pm path", "package:/data/app/base.apk")
ROOT = ("shell id", "uid=0(root)")


@pytest.mark.parametrize(("found", "answers", "wanted", "ok", "text"), [
    ({}, [], None, False, "no Android device is connected"),
    ({"a": "unauthorized"}, [], None, False, "a is unauthorized"),
    ({"a": "device", "b": "device"}, [ROOT], None, False, "several devices"),
    ({"a": "device", "b": "device"}, [ROOT], "b", True, "rooted"),
    ({"a": "device"}, [ROOT], "zz", False, "not connected"),
    ({"a": "device"}, [("su -c id", "uid=0(root)")], None, True, "rooted"),
    ({"a": "device"}, [("ro.kernel.qemu", "1")], None, True, "emulator without root"),
    ({"a": "device"}, [("shell id", "uid=2000(shell)")], None, False, "neither rooted nor an emulator"),
])
def test_android_device_gate(adb, found, answers, wanted, ok, text):
    adb(answers, found)
    serial, note = devices.android(wanted)
    assert bool(serial) is ok and text in note


def test_android_devices_are_not_taken_for_ios(fake):
    fake("frida-ls-devices", "print('Id  Type  Name\\nemulator-5554  usb  Android\\n')")
    fake("frida-ps", "print('  1  init')")
    assert devices.ios()[0] is None
    udid = "00008030-001A2B3C4D5E6F78"
    fake("frida-ls-devices", f"print('emulator-5554  usb  Android\\n{udid}  usb  iPhone')")
    assert devices.ios() == (udid, f"{udid}, Frida server is running")
    fake("frida-ps", "print('Failed to enumerate processes')")
    assert "jailbroken" in devices.ios()[1]


@pytest.fixture
def scan(tmp_path, apk):
    def go(*tools, device="emu1", dynamic_on=True, **config):
        cfg = RunConfig(run_dir=tmp_path / "run", authorized=True, dynamic=dynamic_on, device=device,
                        options={"dynamic_seconds": 1, **config.pop("options", {})}, **config)
        cfg.run_dir.mkdir(exist_ok=True)
        return PhaseManager([t() for t in tools], archive.inspect(apk), cfg).run()

    return go


def test_no_device_means_no_dynamic_phase(adb, scan):
    """TC-12 to TC-14: nothing on the device is touched."""
    for result in (*scan(*dynamic.DYNAMIC, device=None), *scan(*dynamic.DYNAMIC, dynamic_on=False)):
        assert result.status is Status.SKIPPED
        assert result.code in ("SKIPPED_NO_DEVICE", "SKIPPED_NOT_OPTED_IN")
    assert adb.calls() == []


def test_install_app(adb, scan):
    adb([INSTALLED])
    assert "already installed" in scan(dynamic.InstallApp)[0].facts["On device"]
    adb([("install", "adb: failed to install: Failure [INSTALL_FAILED_VERSION_DOWNGRADE]")])
    assert "INSTALL_FAILED_VERSION_DOWNGRADE" in scan(dynamic.InstallApp)[0].reason


def test_phases_wait_for_app_and_frida_server(adb, fake, scan):
    fake("frida", "print('17.0.0')")
    fake("objection", "")
    fake("frida-ps", "print('Failed: unable to connect')")
    assert "not installed on the device" in scan(dynamic.Frida)[0].reason
    adb([INSTALLED])
    for result in scan(dynamic.Frida, dynamic.Objection):
        assert result.code == "SKIPPED_TOOL_MISSING" and "argus device setup" in result.reason


# A stand-in for the frida module: the driver itself runs for real.
FRIDA_MODULE = """
import json, os
class E(Exception): pass
for n in ('ServerNotRunningError InvalidArgumentError ExecutableNotFoundError NotSupportedError ProtocolError '
          'ProcessNotFoundError TransportError PermissionDeniedError TimedOutError').split(): globals()[n] = type(n, (E,), {})
class Script:
    def __init__(s, source): s.source = source
    def on(s, _n, cb): s.cb = cb
    def load(s):
        for e in json.loads(os.environ['FAKE_EVENTS']): s.cb(e if 'type' in e else {'type': 'send', 'payload': e}, None)
class Session:
    def on(s, *_): pass
    def create_script(s, source): return Script(source)
    def detach(s): pass
class Device:
    def spawn(s, app): return 7
    def attach(s, pid): return Session()
    def resume(s, pid): print('resumed')
def get_device(i, timeout): return Device()
"""


@pytest.fixture
def frida(fake, tmp_path, monkeypatch):
    modules = tmp_path / "modules"
    modules.mkdir()
    (modules / "frida.py").write_text(FRIDA_MODULE)
    monkeypatch.setenv("PYTHONPATH", str(modules))
    monkeypatch.setattr(dynamic, "frida_python", lambda: sys.executable)
    fake("frida", "print('17.0.0')")
    fake("frida-ps", "print('  1  init')")
    return lambda *events: monkeypatch.setenv("FAKE_EVENTS", json.dumps(events))


READY = {"kind": "ready", "value": "android"}


def test_frida_findings(adb, frida, scan):
    adb([INSTALLED])
    frida({"kind": "hook", "value": "Cipher"}, READY, {"kind": "cipher", "value": "AES/ECB/PKCS5Padding"},
          {"kind": "cipher", "value": "AES/GCM/NoPadding"}, {"kind": "url", "value": "https://ok"}, {"kind": "url", "value": "http://bad"},
          {"kind": "world-accessible-prefs", "value": "creds mode 1"})
    result = scan(dynamic.Frida)[0]
    assert result.status is Status.SUCCESS, result.reason
    assert {f.id: f.evidence for f in result.findings} == {
        "runtime-ecb": "AES/ECB/PKCS5Padding", "runtime-cleartext": "http://bad", "runtime-world-prefs": "creds mode 1"}
    assert result.facts == {"Runtime hooks": "1"}


def test_frida_script_that_never_starts_is_a_failure(adb, frida, scan):
    adb([INSTALLED])
    frida({"type": "error", "description": "ReferenceError: x"})
    result = scan(dynamic.Frida)[0]
    assert result.status is Status.FAILED and "ReferenceError" in result.reason


MITMDUMP = """
import socket, time
s = socket.socket(); s.bind(('127.0.0.1', int(args[args.index('--listen-port') + 1]))); s.listen()
events = [
 {'kind': 'request', 'scheme': 'http', 'host': 'h', 'path': '/login', 'method': 'POST', 'sensitive_in_url': [], 'sensitive_in_body': ['password'], 'authorization': False},
 {'kind': 'request', 'scheme': 'https', 'host': 'h', 'path': '/x', 'method': 'GET', 'sensitive_in_url': ['token'], 'sensitive_in_body': [], 'authorization': True},
 {'kind': 'refused', 'host': 'pinned.example'}]
pathlib.Path(os.environ['ARGUS_TRAFFIC']).write_text('\\n'.join(map(json.dumps, events)))
time.sleep(60)
"""


def test_traffic_and_the_device_proxy_is_always_restored(adb, frida, fake, scan):
    adb([INSTALLED, ("get global http_proxy", "corp.proxy:3128")])
    fake("mitmdump", MITMDUMP)
    frida(READY, {"kind": "pinning", "value": "okhttp3"})
    result = scan(dynamic.Mitmproxy)[0]
    assert result.status is Status.SUCCESS, result.reason
    severities = {f.id: f.severity for f in result.findings}
    assert severities == {"traffic-credentials": "high", "traffic-cleartext": "medium", "traffic-secret-in-url": "medium",
                          "traffic-refused": "info", "pinning-bypassed": "info"}
    assert result.facts["Pinning bypass"] == "active"
    puts = [c for c in adb.calls() if "settings put" in c]
    assert "127.0.0.1:" in puts[0] and puts[-1].endswith("http_proxy corp.proxy:3128")
    # Without a Frida server the capture still happens.
    fake("frida-ps", "print('no')")
    adb([INSTALLED, ("get global http_proxy", "null")])
    result = scan(dynamic.Mitmproxy)[0]
    assert result.facts["Pinning bypass"].startswith("not active") and result.findings
    assert [c for c in adb.calls() if "settings put" in c][-1].endswith("http_proxy :0")
    # ... and a phase that runs out of time puts the setting back too.
    fake("frida-ps", "print('  1 init')")
    adb([INSTALLED])
    assert scan(dynamic.Mitmproxy, timeout=1, options={"dynamic_seconds": 1})[0].status in (Status.SUCCESS, Status.TIMEOUT)
    assert [c for c in adb.calls() if "settings put" in c][-1].endswith("http_proxy :0")


def test_drozer(adb, fake, scan):
    fake("drozer", """
c = args[-1]
if 'attacksurface' in c: print('Attack Surface:\\n  5 activities exported\\n  1 content providers exported')
elif 'injection' in c: print('Not Vulnerable:\\n  content://a/ok\\n\\nInjection in Projection:\\n  content://a/t/\\n  content://a/t\\n\\nInjection in Selection:\\n  No vulnerabilities found.')
elif 'traversal' in c: print('Vulnerable Providers:\\n  No vulnerable providers found.')
else: print('For sure accessible content URIs:\\n  content://a/t')
""")
    adb([INSTALLED])
    assert "agent app is not on the device" in scan(dynamic.Drozer)[0].reason
    adb([INSTALLED, ("pm list packages", "package:com.withsecure.dz")])
    result = scan(dynamic.Drozer)[0]
    assert {f.id: f.evidence for f in result.findings} == {"drozer-sql-injection": "content://a/t", "drozer-open-provider": "content://a/t"}
    assert result.facts["Reachable by other apps"] == "5 activities, 1 content providers"
    assert any("forward --remove" in c for c in adb.calls())
    fake("drozer", "print('There was a problem connecting to the drozer Server.')")
    assert "switch its server on" in scan(dynamic.Drozer)[0].reason


def test_objection(adb, frida, fake, scan):
    adb([INSTALLED, ("pidof", "4242")])
    fake("objection", "assert '4242' in args\nprint('Found 3 classes\\nUnloading objection agent...'); sys.exit(1)")
    assert scan(dynamic.Objection)[0].facts == {"Activities loaded": "3"}
    fake("objection", "print('Unable to find process'); sys.exit(1)")
    assert "Unable to find process" in scan(dynamic.Objection)[0].reason


def test_storage(adb, scan, tmp_path):
    path = tmp_path / "data.tar"
    with tarfile.open(path, "w") as tar:
        for name, data in (("shared_prefs/c.xml", b'<string name="password">S3cretPassw0rd!</string>'), ("cache/x", b"x")):
            info = tarfile.TarInfo("./" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    adb([INSTALLED, ROOT, ("tar -cf", f"FILE:{path}"), ("logcat", "token=ghp_" + "a1B2" * 9), ("find", "/data/data/com.example.vuln/files/x")])
    result = scan(dynamic.DeviceStorage)[0]
    assert result.status is Status.SUCCESS, result.reason
    assert any(f.location.endswith("shared_prefs/c.xml") and "S3cretPassw0rd!" not in f.evidence for f in result.findings)
    assert any(f.location == "system log" for f in result.findings)
    assert result.findings[-1].id == "storage-world-readable" and result.facts["Files in private storage"] == "2"
    adb([INSTALLED])
    assert "needs root" in scan(dynamic.DeviceStorage)[0].reason


@pytest.mark.parametrize("name", ["com.a; rm -rf /", "$(id)", "com.a'b", "-n"])
def test_hostile_package_names_never_reach_the_device_shell(adb, name):
    with pytest.raises(ToolError):
        Device(RunConfig(device="emu1"), name)
    assert adb.calls() == []


def test_device_setup(adb, frida, monkeypatch, tmp_path):
    server = tmp_path / "server"
    server.write_text("x")
    asked = []
    monkeypatch.setattr(device_setup, "download_frida", lambda version, name: asked.append(name) or server)
    adb([ROOT, ("ro.product.cpu.abi", "arm64-v8a"), ("pidof", "99")])
    assert device_setup.setup()
    assert asked == ["server-17.0.0-android-arm64"]
    adb([("su -c id", "uid=0"), ("ro.product.cpu.abi", "mips")])
    with pytest.raises(ToolError, match="processor"):
        device_setup.setup()
    adb([("ro.kernel.qemu", "1")])
    with pytest.raises(ToolError, match="needs root"):
        device_setup.setup()


# -- argus patch ----------------------------------------------------------------------------------------

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" xmlns:dist="http://schemas.android.com/apk/distribution" package="com.a">
<application android:label="x"><activity android:name=".Main"><intent-filter>
<category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity></application></manifest>"""


def test_patch_manifest(tmp_path):
    (tmp_path / "AndroidManifest.xml").write_text(MANIFEST)
    patch.edit(tmp_path, debuggable=True, gadget=False)
    text = (tmp_path / "AndroidManifest.xml").read_text()
    assert 'android:networkSecurityConfig="@xml/argus_network_security"' in text and 'android:debuggable="true"' in text
    assert 'src="user"' in (tmp_path / "res/xml/argus_network_security.xml").read_text()
    assert patch.launcher(tmp_path) == "com.a.Main"
    (tmp_path / "AndroidManifest.xml").write_text('<!DOCTYPE x [<!ENTITY a "b">]>' + MANIFEST.split("?>", 1)[1])
    with pytest.raises(ToolError, match="DOCTYPE"):
        patch.edit(tmp_path, False, False)


@pytest.mark.parametrize("body", [
    ".class public La;\n.super Lb;\n\n.method public x()V\n    .locals 0\n    return-void\n.end method\n",
    ".class public La;\n.super Lb;\n\n.method static constructor <clinit>()V\n    .locals 0\n\n    return-void\n.end method\n",
    ".class public La;\n.super Lb;\n",
])
def test_patch_loads_the_gadget_exactly_once(tmp_path, body):
    file = tmp_path / "smali/com/a/Main.smali"
    file.parent.mkdir(parents=True)
    file.write_text(body)
    patch.load_library(tmp_path, "com.a.Main")
    text = file.read_text()
    assert text.count("loadLibrary") == 1 and text.count("<clinit>") == 1 and ".locals 1" in text
    with pytest.raises(ToolError, match="packed"):
        patch.load_library(tmp_path, "com.a.Gone")


def test_patch_refuses_to_overwrite_the_original(apk):
    with pytest.raises(ToolError, match="different name"):
        patch.patch(str(apk), str(apk))
