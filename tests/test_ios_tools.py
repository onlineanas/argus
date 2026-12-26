import json
import os

import fixtures
import pytest

from argus_mobile.model import Status
from argus_mobile.tools import dynamic, ios


@pytest.fixture
def app(tmp_path):
    return fixtures.make_ipa(tmp_path / "b.ipa", files={"Test": b"x"})


IPSW = """
if '--arch' in args and FAT is False: print('⨯ not a universal binary'); sys.exit(1)
if 'class-dump' in args: print('@interface Login : UIViewController\\n@interface JailbreakCheck : NSObject\\n-[X isJailbroken]\\nUIWebView *w;')
else: print('header\\n<dict><key>get-task-allow</key><true/><key>keychain-access-groups</key><array><string>T.*</string></array></dict>\\n</plist>')
"""


@pytest.mark.parametrize("fat", [True, False])
def test_ipsw(fake, run, app, fat):
    fake("ipsw", IPSW.replace("FAT", str(fat)))
    result = run(ios.Ipsw, app)
    assert result.status is Status.SUCCESS, result.reason
    assert {f.id for f in result.findings} == {"ios-get-task-allow", "ios-keychain-wildcard", "ios-uiwebview", "ios-jailbreak-check"}
    assert result.facts["Objective-C classes"] == "2"


def test_ipsw_with_nothing_to_say_is_a_failure(fake, run, app):
    fake("ipsw", "print('error')")
    assert run(ios.Ipsw, app).status is Status.FAILED


@pytest.mark.parametrize(("text", "ids"), [
    ("- path: x\\n  digest_type: sha1\\n  - subject: CN=iPhone Distribution: A, C=US", {"ios-sha1-signature"}),
    ("- path: x\\n  digest_type: sha256\\n  - subject: CN=Apple Root CA, O=Apple Inc., C=US", {"ios-adhoc-signature"}),
    ("- path: x", {"ios-unsigned"}),
])
def test_rcodesign(fake, run, app, text, ids):
    fake("rcodesign", f"print('{text}')")
    assert {f.id for f in run(ios.Rcodesign, app).findings} == ids


def test_ios_device_phases_need_a_device(run, app):
    for tool in (ios.Bagbak, dynamic.Frida, dynamic.Objection):
        assert run(tool, app).code == "SKIPPED_NO_DEVICE"
    for tool in (dynamic.Mitmproxy, dynamic.Drozer, dynamic.InstallApp, dynamic.DeviceStorage):
        assert run(tool, app, dynamic=True, device="u").code == "SKIPPED_PLATFORM_MISMATCH"


def test_bagbak(fake, run, app):
    fake("frida-ps", "print('  1 launchd')")
    fake("bagbak", "assert args[:2] == ['-D', 'u']\npathlib.Path(args[3]).write_text('ipa')")
    result = run(ios.Bagbak, app, dynamic=True, device="u")
    assert result.status is Status.SUCCESS and "scan it" in result.facts["Decrypted copy"]
    fake("bagbak", "pass")
    assert "is the app installed" in run(ios.Bagbak, app, dynamic=True, device="u").reason


def test_objection_runs_ios_commands(fake, run, app):
    fake("frida-ps", "print('  1 launchd')")
    fake("objection", "open(os.environ['ARGUS_HOME'] + '/calls', 'a').write(json.dumps(args) + '\\n'); print('Unloading objection agent')")
    assert run(dynamic.Objection, app, dynamic=True, device="u").status is Status.SUCCESS
    calls = [json.loads(line) for line in open(os.environ["ARGUS_HOME"] + "/calls")]
    assert ["run", "ios keychain dump"] == calls[1][-2:] and "-s" in calls[0]
