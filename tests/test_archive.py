import zipfile

import fixtures
import pytest

from argus_mobile import archive, axml


def test_apk_is_identified(apk):
    target = archive.inspect(apk)
    assert (target.platform, target.app_id, target.version) == ("android", "com.example.vuln", "1.2")
    assert len(target.sha256) == 64 and target.size_bytes == apk.stat().st_size


def test_ipa_is_identified(ipa):
    target = archive.inspect(ipa)
    assert (target.platform, target.app_id, target.version) == ("ios", "com.example.iosvuln", "3.1")


def zipped(path, **files):
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in files.items():
            zf.writestr(name.replace("__", "/").replace("_DOT_", "."), data)
    return path


def test_rejections_say_why(tmp_path, apk):
    def reason(path, kind=None):
        with pytest.raises(archive.InvalidTarget) as err:
            archive.inspect(path, kind)
        return str(err.value)

    text = tmp_path / "a.apk"
    text.write_text("not a zip")
    assert "not a valid archive" in reason(text)
    text.write_bytes(apk.read_bytes()[:200])
    assert "not a valid archive" in reason(text)
    text.write_bytes(b"")
    assert "empty" in reason(text)
    assert "does not exist" in reason(tmp_path / "nope.apk")
    assert "not a file" in reason(tmp_path)
    assert "is an APK, not an IPA" in reason(apk, "ipa")
    assert "neither" in reason(zipped(tmp_path / "b.zip", readme="x"))
    assert "split APKs" in reason(zipped(tmp_path / "c.xapk", base_DOT_apk="x"))
    assert "App Bundle" in reason(zipped(tmp_path / "d.aab", base__manifest__AndroidManifest_DOT_xml="x"))
    assert "no classes.dex" in reason(zipped(tmp_path / "e.apk", AndroidManifest_DOT_xml="x"))
    assert "cannot be parsed" in reason(zipped(tmp_path / "f.apk", AndroidManifest_DOT_xml="x", classes_DOT_dex="x"))
    assert "Info.plist cannot be parsed" in reason(
        zipped(tmp_path / "g.ipa", Payload__A_DOT_app__Info_DOT_plist=b"bplist00garbage"))


def test_extract_stays_inside_the_folder(tmp_path):
    evil = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        for name in ("../escape", "/abs", "a/../../escape2", "ok/file", "ok"):
            zf.writestr(name, "x")
    dest = tmp_path / "out" / "deep"
    archive.extract(evil, dest)
    written = {p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file()}
    assert written == {"evil.zip", "out/deep/ok/file"}


def test_axml_round_trip():
    root = axml.parse(fixtures.axml(fixtures.VULNERABLE))
    app = root.find("application")
    assert root.get("package") == "com.example.vuln"
    assert app.get(axml.ANDROID + "debuggable") == "true"
    assert root.find("uses-sdk").get(axml.ANDROID + "minSdkVersion") == "19"


def test_axml_survives_damage():
    data = fixtures.axml(fixtures.VULNERABLE)
    for cut in range(0, len(data), 7):
        for broken in (data[:cut], data[:cut] + b"\xff" * 8 + data[cut + 8 :]):
            try:
                axml.parse(broken)
            except axml.AxmlError:
                pass


def test_axml_refuses_entities():
    with pytest.raises(axml.AxmlError, match="DTD"):
        axml.parse(b'<!DOCTYPE a [<!ENTITY b "c">]><a>&b;</a>')
