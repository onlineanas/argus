"""`argus patch`: rebuild an APK so that its traffic can be inspected, then sign it.

For test copies of apps you are authorized to test. The result carries a throwaway signature, so
it installs beside nothing: the original has to be removed from the device first.
"""

from __future__ import annotations

import re
import secrets
import shutil
import tempfile
import zipfile
from pathlib import Path
from xml.etree import ElementTree

from . import archive, device_setup, proc
from .model import ToolError
from .tools.dynamic import frida_python, frida_scripts
from .ui import say

ANDROID = "{http://schemas.android.com/apk/res/android}"
NETWORK_CONFIG = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" overridePins="true" />
        </trust-anchors>
    </base-config>
</network-security-config>
"""
ABIS = {"arm64-v8a": "arm64", "armeabi-v7a": "arm", "x86_64": "x86_64", "x86": "x86"}
KEYSTORE_PASSWORD = "argus-test"  # protects nothing: the key only ever signs throwaway test builds


def need(name: str, package: str) -> str:
    path = proc.which(name)
    if not path:
        raise ToolError(f"{name} is not installed (sudo apt install {package})")
    return path


def patch(source: str, output: str | None, debuggable: bool = False, gadget: bool = False, sign_only: bool = False) -> Path:
    target = archive.inspect(source, "apk")
    dest = Path(output) if output else target.path.with_name(f"{target.path.stem}-argus.apk")
    if dest.resolve() == target.path.resolve():
        raise ToolError("the patched copy needs a different name than the original")
    log = proc.tools_home() / "logs" / "patch.log"
    with tempfile.TemporaryDirectory(prefix="argus-patch-") as tmp:
        built = Path(tmp) / "built.apk"
        if sign_only:
            shutil.copyfile(target.path, built)
        else:
            if not (apktool := proc.which("apktool")):
                raise ToolError("Apktool is not installed (argus install apktool)")
            folder = Path(tmp) / "app"
            say("  Unpacking …")
            # Code stays untouched unless the gadget has to be loaded from it; decoding it risks breaking it.
            proc.run([apktool, "d", "-f", *([] if gadget else ["-s"]), "-o", str(folder), str(target.path)], 600, log)
            edit(folder, debuggable, gadget)
            if gadget:
                add_gadget(folder, target.path)
            say("  Rebuilding …")
            proc.run([apktool, "b", "-o", str(built), str(folder)], 900, log)
        say("  Aligning and signing …")
        align_and_sign(built, dest, log)
    return dest


def edit(folder: Path, debuggable: bool, gadget: bool) -> None:
    path = folder / "AndroidManifest.xml"
    text = path.read_text(encoding="utf-8")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ToolError("the manifest contains an XML DOCTYPE, which no real app has")
    for prefix, uri in re.findall(r'xmlns:(\w+)="([^"]+)"', text):
        ElementTree.register_namespace(prefix, uri)
    tree = ElementTree.ElementTree(ElementTree.fromstring(text))
    app = tree.getroot().find("application")
    if app is None:
        raise ToolError("the manifest has no application element")
    xml = folder / "res" / "xml"
    xml.mkdir(parents=True, exist_ok=True)
    (xml / "argus_network_security.xml").write_text(NETWORK_CONFIG, encoding="utf-8")
    app.set(ANDROID + "networkSecurityConfig", "@xml/argus_network_security")
    app.set(ANDROID + "usesCleartextTraffic", "true")
    if debuggable:
        app.set(ANDROID + "debuggable", "true")
    if gadget:
        app.set(ANDROID + "extractNativeLibs", "true")
    tree.write(path, encoding="utf-8", xml_declaration=True)


def launcher(folder: Path) -> str:
    root = ElementTree.parse(folder / "AndroidManifest.xml").getroot()
    app = root.find("application")
    # The Application class starts before any activity, so prefer it.
    names = [app.get(ANDROID + "name")] if app.get(ANDROID + "name") else []
    for activity in [*app.findall("activity"), *app.findall("activity-alias")]:
        categories = [c.get(ANDROID + "name") for c in activity.iter("category")]
        if "android.intent.category.LAUNCHER" in categories:
            names.append(activity.get(ANDROID + "targetActivity") or activity.get(ANDROID + "name"))
    if not names or not names[0]:
        raise ToolError("no class to load the Frida gadget from was found")
    name = names[0]
    package = root.get("package", "")
    return package + name if name.startswith(".") else name if "." in name else f"{package}.{name}"


def add_gadget(folder: Path, apk: Path) -> None:
    """Load the Frida gadget, with the Argus pinning bypass, from the first class the app runs."""
    frida = proc.which("frida")
    if not frida:
        raise ToolError("Frida is not installed (argus install frida)")
    version = proc.quick([frida, "--version"]).strip()
    with zipfile.ZipFile(apk) as zf:
        abis = {n.split("/")[1] for n in zf.namelist() if re.match(r"lib/[^/]+/.+\.so$", n)} & set(ABIS) or set(ABIS)
    script = bundled_script()
    for abi in sorted(abis):
        libs = folder / "lib" / abi
        libs.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(device_setup.download_frida(version, f"gadget-{version}-android-{ABIS[abi]}.so"), libs / "libargus-gadget.so")
        (libs / "libargus-gadget.script.so").write_text(script, encoding="utf-8")
        (libs / "libargus-gadget.config.so").write_text(
            '{"interaction": {"type": "script", "path": "libargus-gadget.script.so"}}', encoding="utf-8")
    load_library(folder, launcher(folder))


def bundled_script() -> str:
    """The pinning bypass as one file, with the Java bridge that Frida 17 leaves out."""
    code = "import pathlib, frida_tools; print((pathlib.Path(frida_tools.__file__).parent / 'bridges/java.js').read_text())"
    java = proc.quick([frida_python() or "python3", "-c", code])
    if "bridge" not in java:
        raise ToolError("the Java bridge of frida-tools was not found")
    parts = ["const ARGUS = {observe: false, bypass: true};",
             "if (typeof Java === 'undefined') { globalThis.Java = (function () { " + java + "\nreturn bridge; })(); }"]
    return "\n".join([*parts, *(Path(p).read_text(encoding="utf-8") for p in frida_scripts("android"))])


def load_library(folder: Path, class_name: str) -> None:
    relative = class_name.replace(".", "/") + ".smali"
    file = next((p for d in sorted(folder.glob("smali*")) if (p := d / relative).is_file()), None)
    if file is None:
        raise ToolError(f"the class {class_name} is not in the APK, probably because the app is packed")
    text = file.read_text(encoding="utf-8")
    call = '    const-string v0, "argus-gadget"\n    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n'
    clinit = re.search(r"^\.method .*static .*constructor <clinit>\(\)V\n(?:\s*\n)*\s*\.(registers|locals) (\d+)\n", text, re.M)
    if clinit:
        kind, count = clinit.groups()
        text = text[: clinit.start(2)] + str(max(int(count), 1)) + "\n" + call + text[clinit.end():]
    else:
        body = f"\n.method static constructor <clinit>()V\n    .locals 1\n{call}    return-void\n.end method\n"
        at = text.find("\n.method ")
        text = text + body if at < 0 else text[:at] + "\n" + body + text[at:]
    file.write_text(text, encoding="utf-8")


def align_and_sign(built: Path, dest: Path, log: Path) -> None:
    aligned = built.with_name("aligned.apk")
    proc.run([need("zipalign", "zipalign"), "-p", "-f", "4", str(built), str(aligned)], 300, log)
    store = proc.tools_home() / "argus-test.keystore"
    if not store.exists():
        store.parent.mkdir(parents=True, exist_ok=True)
        proc.run([need("keytool", "default-jre-headless"), "-genkeypair", "-keystore", str(store), "-storepass", KEYSTORE_PASSWORD,
                  "-keypass", KEYSTORE_PASSWORD, "-alias", "argus", "-keyalg", "RSA", "-keysize", "3072", "-validity", "10000",
                  "-dname", f"CN=Argus test build {secrets.token_hex(4)}"], 120, log)
    signer = need("apksigner", "apksigner")
    proc.run([signer, "sign", "--ks", str(store), "--ks-pass", f"pass:{KEYSTORE_PASSWORD}", "--ks-key-alias", "argus",
              "--out", str(dest), str(aligned)], 300, log)
    dest.with_name(dest.name + ".idsig").unlink(missing_ok=True)
    proc.run([signer, "verify", str(dest)], 120, log)

