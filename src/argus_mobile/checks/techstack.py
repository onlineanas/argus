"""What the app is built with, so the right follow-up tools can be chosen."""

from __future__ import annotations

import re
import zipfile

from .. import archive, axml
from ..model import PhaseResult, RunConfig, Target
from ..tools.base import Tool

MARKERS = (
    ("Flutter", r"(lib/[^/]+/libflutter\.so|Frameworks/Flutter\.framework/)"),
    ("React Native", r"(assets/index\.android\.bundle|main\.jsbundle|lib/[^/]+/libreactnative(jni)?\.so)"),
    ("Hermes engine", r"(lib/[^/]+/libhermes[^/]*\.so|Frameworks/hermes\.framework/)"),
    ("Xamarin / .NET", r"(assemblies/|lib/[^/]+/libmonodroid\.so|lib/[^/]+/libassemblies|\.app/Xamarin)"),
    ("Cordova / Ionic", r"(assets/www/cordova\.js|\.app/www/cordova\.js)"),
    ("Capacitor", r"(assets/capacitor\.config\.json|\.app/capacitor\.config\.json)"),
    ("Unity", r"(lib/[^/]+/libunity\.so|Frameworks/UnityFramework\.framework/)"),
    ("IL2CPP", r"lib/[^/]+/libil2cpp\.so"),
    ("Kotlin", r"(kotlin/.*\.kotlin_builtins|META-INF/[^/]*\.kotlin_module)"),
    ("Swift", r"Frameworks/libswiftCore\.dylib"),
)


def detect(names: list[str]) -> list[str]:
    return [label for label, pattern in MARKERS if any(re.search(pattern, n) for n in names)]


class TechStack(Tool):
    id = "techstack"
    name = "Technology detection"
    platforms = ("android", "ios")
    tier = "builtin"
    license = "MIT"
    summary = "Framework, SDK levels, CPU architectures, permissions and library versions"
    timeout = 60

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        with zipfile.ZipFile(target.path) as zf:
            names = zf.namelist()
            artifacts: dict[str, str] = {}
            facts: dict[str, object] = {"Frameworks": ", ".join(detect(names)) or "native"}
            if target.platform == "android":
                root = archive.manifest(zf)
                sdk = root.find("uses-sdk")
                for label, key in (("Minimum SDK", "minSdkVersion"), ("Target SDK", "targetSdkVersion")):
                    facts[label] = (sdk.get(axml.ANDROID + key) if sdk is not None else None) or "not set"
                facts["Architectures"] = ", ".join(sorted({n.split("/")[1] for n in names if re.match(r"lib/[^/]+/.+\.so$", n)})) or "none"
                facts["Permissions"] = ", ".join(sorted(
                    p.get(axml.ANDROID + "name", "").removeprefix("android.permission.")
                    for p in root.findall("uses-permission"))) or "none"
                versions = []
                for name in names:
                    if re.fullmatch(r"META-INF/[^/]+\.version", name) and len(versions) < 200:
                        value = archive.read_member(zf, name, 100).decode("utf-8", "replace").strip()
                        if re.fullmatch(r"\d[\w.+-]*", value):
                            versions.append(f"{name[9:-8].replace('_', ':', 1)} {value}")
                if versions:
                    facts["Libraries"] = ", ".join(sorted(versions))
                    path = config.workdir(self.id) / "libraries.txt"
                    path.write_text("\n".join(sorted(versions)), encoding="utf-8")
                    artifacts["libraries"] = str(path)
            else:
                info = archive.load_plist(archive.read_member(zf, archive.app_dir(zf) + "Info.plist"))
                facts["Minimum iOS"] = str(info.get("MinimumOSVersion", "not set"))
                facts["Built with SDK"] = str(info.get("DTSDKName", "unknown"))
                facts["Embedded frameworks"] = ", ".join(sorted({
                    m.group(1) for n in names if (m := re.search(r"\.app/Frameworks/([^/]+)\.framework/", n))})) or "none"
                facts["Usage descriptions"] = ", ".join(sorted(k for k in info if k.endswith("UsageDescription"))) or "none"
        return self.result(facts=facts, artifacts=artifacts)
