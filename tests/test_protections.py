"""The table of protections: what is there, what is not, and what cannot be told."""

import struct

import fixtures
import pytest

from argus_mobile import archive, report, report_html
from argus_mobile.checks import protections
from argus_mobile.checks.protections import MISSING, PRESENT, UNKNOWN, Protections, dex_classes, mach_o, r8_marker, renamed
from argus_mobile.model import Finding, PhaseResult, RunConfig


def dex(classes, extra=()):
    """A DEX file that defines these classes and does nothing else."""
    names = [f"L{c};" for c in classes]
    strings = [*names, *extra]
    ids, types, defs = 0x70, 0x70 + 4 * len(strings), 0x70 + 4 * len(strings) + 4 * len(names)
    base, table, data = defs + 32 * len(names), b"", b""
    for text in strings:
        table += struct.pack("<I", base + len(data))
        size = len(text)
        data += (bytes([size]) if size < 0x80 else bytes([size & 0x7F | 0x80, size >> 7])) + text.encode() + b"\0"
    header = bytearray(0x70)
    header[:8] = b"dex\n035\0"
    struct.pack_into("<IIII", header, 0x38, len(strings), ids, len(names), types)
    struct.pack_into("<II", header, 0x60, len(names), defs)
    return (bytes(header) + table + struct.pack(f"<{len(names)}I", *range(len(names)))
            + b"".join(struct.pack("<8I", i, *[0] * 7) for i in range(len(names))) + data)


def program(flags=0x200000, crypt=0, imports=("___stack_chk_fail", "_objc_release"), private=0, text=b"", fat=False):
    """A 64-bit Mach-O with a header, an encryption entry and a symbol table."""
    names = [(n, 0x01) for n in imports] + [(f"_private{i}", 0x0E) for i in range(private)]
    symbols, pool = b"", b"\0"
    for name, kind in names:
        symbols += struct.pack("<IBBHQ", len(pool), kind, 0, 0, 0)
        pool += name.encode() + b"\0"
    at = 32 + 24 + 24
    commands = struct.pack("<IIIIII", 0x2C, 24, 0, 0, crypt, 0) + struct.pack("<IIIIII", 2, 24, at, len(names), at + len(symbols), len(pool))
    data = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 2, len(commands), flags, 0) + commands + symbols + pool + b"\0" + text + b"\0"
    if fat:
        data = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x0100000C, 0, 4096, len(data), 12) + b"\0" * (4096 - 28) + data
    return data


@pytest.fixture
def check(tmp_path):
    def run(path, source=None):
        artifacts = {"jadx_sources": str(source)} if source else {}
        result = Protections().run(archive.inspect(path), RunConfig(run_dir=tmp_path / "run", authorized=True, artifacts=artifacts), 60)
        return {p["id"]: p for p in protections.load([result])}, result

    return run


OWN = [f"com/example/vuln/{n}" for n in ("Main", "Login", "Admin", "Session", "Transfer", "Crypto", "Store", "Api", "Model", "Screen", "Token", "Helper")]


def test_class_names_are_read_from_dex():
    assert dex_classes(dex([*OWN, "x" * 200])) == [*OWN, "x" * 200]
    assert dex_classes(b"dex\n035\0" + b"\xff" * 200) == [] and dex_classes(b"") == []


def test_libraries_do_not_count_as_obfuscated_code():
    library = [f"com/google/android/gms/internal/{a}{b}" for a in "abcdef" for b in "abcdef"]
    generated = ["com/example/vuln/R", "com/example/vuln/R$id", "com/example/vuln/BuildConfig", "com/example/vuln/Main$1"]
    assert renamed([*OWN, *library, *generated], "com.example.vuln") == (0, 12)


def test_names_shortened_in_place_and_moved_elsewhere():
    assert renamed([*OWN[:3], *(f"com/example/vuln/{c}" for c in "abcdef")], "com.example.vuln") == (6, 9)
    assert renamed([*OWN[:5], *(f"a/b/{c}" for c in "abcdefghij")], "com.example.vuln") == (10, 15)


def test_r8_marker():
    assert r8_marker(b'x\n~~R8{"compilation-mode":"release","version":"8.5.35"}\ny')["version"] == "8.5.35"
    assert r8_marker(b'~~D8{"version":"8.5.35"}') == {} and r8_marker(b"~~R8{broken}") == {}


def test_android_without_protections(check, tmp_path):
    path = fixtures.make_apk(tmp_path / "a.apk", files={"classes2.dex": dex(OWN)})
    source = tmp_path / "src"
    (source / "com/example/vuln").mkdir(parents=True)
    (source / "com/example/vuln/Main.java").write_text("class Main {}")
    found, result = check(path, source)
    assert {k for k, p in found.items() if p["state"] == MISSING} == {
        "pinning", "https", "screenshots", "root", "tapjacking", "obfuscation", "debugging", "backup"}
    assert [f.title for f in result.findings] == ["The app's code is not obfuscated"]  # the rest is reported by other phases


def test_android_with_protections(check, tmp_path):
    path = fixtures.make_apk(tmp_path / "a.apk", manifest=fixtures.CLEAN, files={
        "classes2.dex": dex([f"com/example/clean/{c}" for c in "abcdefghijkl"], ['~~R8{"version":"8.5.35"}'])})
    source = tmp_path / "src"
    (source / "com/example").mkdir(parents=True)
    (source / "com/example/A.java").write_text(
        'window.addFlags(8192);\nnew CertificatePinner.Builder();\nnew File("/system/xbin/su");\nview.setFilterTouchesWhenObscured(true);')
    found, result = check(path, source)
    assert all(p["state"] == PRESENT for p in found.values()) and not result.findings
    assert found["root"]["detail"] == "com/example/A.java:3" and result.facts["Built with"] == "R8 8.5.35"


def test_library_code_is_no_protection_of_the_app(check, tmp_path):
    source = tmp_path / "src"
    for name, text in (("okhttp3/A.java", "new CertificatePinner.Builder()"), ("com/example/B.java", "class B {}")):
        (source / name).parent.mkdir(parents=True)
        (source / name).write_text(text)
    assert check(fixtures.make_apk(tmp_path / "a.apk"), source)[0]["pinning"]["state"] == MISSING


def test_nothing_is_called_missing_when_it_could_not_be_seen(check, tmp_path):
    found, result = check(fixtures.make_apk(tmp_path / "a.apk"))
    assert {found[k]["state"] for k in ("pinning", "screenshots", "root", "tapjacking", "obfuscation")} == {UNKNOWN}
    assert not result.findings


@pytest.mark.parametrize("fat", [False, True])
def test_ios_program(check, tmp_path, fat):
    found, result = check(fixtures.make_ipa(tmp_path / "a.ipa", files={"Test": program(fat=fat)}))
    assert {k for k, p in found.items() if p["state"] == PRESENT} == {"pie", "canary", "arc", "symbols", "debugging"}
    assert {f.id for f in result.findings} == {"no-pinning", "no-screenshots", "no-jailbreak"}


def test_ios_weak_program(check, tmp_path):
    data = program(flags=0, imports=(), private=80, text=b"cydia://package/x\0_UIApplicationUserDidTakeScreenshotNotification")
    found, _ = check(fixtures.make_ipa(tmp_path / "a.ipa", files={"Test": data}, provision=fixtures.profile(True)))
    assert {found[k]["state"] for k in ("pie", "canary", "arc", "symbols", "debugging")} == {MISSING}
    assert found["jailbreak"]["state"] == found["screenshots"]["state"] == PRESENT


@pytest.mark.parametrize("files, state", [
    ({"Test": program(imports=("_SecTrustEvaluate",)), "server.cer": b"x"}, PRESENT),
    ({"Test": program(), "server.cer": b"x"}, MISSING),
    ({"Test": program(text=b"PinnedCertificatesTrustEvaluator")}, UNKNOWN),
    ({"Test": program(), "Frameworks/Core.framework/Core": program(text=b"kTSKPublicKeyHashes")}, PRESENT),
])
def test_ios_pinning(check, tmp_path, files, state):
    assert check(fixtures.make_ipa(tmp_path / "a.ipa", files=files))[0]["pinning"]["state"] == state


def test_encrypted_or_missing_program_is_unknown(check, tmp_path):
    found, result = check(fixtures.make_ipa(tmp_path / "a.ipa", files={"Test": program(crypt=1)}))
    assert {found[k]["state"] for k in ("pinning", "screenshots", "jailbreak")} == {UNKNOWN} and found["encryption"]["state"] == PRESENT
    assert not result.findings
    found, _ = check(fixtures.make_ipa(tmp_path / "b.ipa"))
    assert {found[k]["state"] for k in ("pie", "canary", "arc", "encryption", "symbols", "pinning")} == {UNKNOWN}
    assert mach_o(b"\xca\xfe\xba\xbe\0\0\0\x05") is None and mach_o(struct.pack("<I", 0xFEEDFACF)) is None


def test_the_table_is_in_every_report(tmp_path):
    from datetime import datetime, timezone

    path = fixtures.make_ipa(tmp_path / "a.ipa", files={"Test": program(text=b"<script>cydia://")})
    target, config = archive.inspect(path), RunConfig(run_dir=tmp_path / "run", authorized=True)
    config.run_dir.mkdir()
    data = report.build(target, config, [Protections().run(target, config, 60)], datetime.now(timezone.utc))
    assert next(p for p in data["protections"] if p["id"] == "pie")["state"] == PRESENT
    assert "| Random memory layout (PIE, ASLR) | Present |" in report.markdown(data)
    page = report_html.render(data)
    assert "id=protections" in page and "Random memory layout (PIE, ASLR)" in page


def test_a_tool_that_missed_a_protection_is_corrected(tmp_path):
    table = tmp_path / "p.json"
    table.write_text('[{"id": "root", "name": "Root detection", "state": "present"}, {"id": "screenshots", "name": "S", "state": "missing"}]')
    told = [Finding("android_root_detection", "No root detection found", "info"), Finding("android_prevent_screenshot", "Screenshots are not blocked", "info")]
    phases = [PhaseResult("mobsfscan", "mobsfscan", findings=told), PhaseResult("protections", "P", artifacts={"protections": str(table)})]
    assert [f["title"] for f in report.problems(phases, [])] == ["Screenshots are not blocked"]
