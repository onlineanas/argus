# Tools, licenses and how far each was checked

Argus runs other people's programs. It does not contain them. Each one runs as its own process and keeps its own license.
`argus phases` prints the live version of this list, and `argus versions` compares what you have with the latest release.

"Verified" says what was really done in December 2026, not what should work. [TESTING.md](TESTING.md) has the details.

### 1. Built-in checks

| Phase | Tool | Platform | License | What it does | Verified |
|---|---|---|---|---|---|
| `misconfig` | Misconfiguration check | Android and iOS | MIT | SDK level, debuggable, backup, cleartext traffic, exported components, ATS, file sharing | Unit tests, and real scans on all four systems |
| `protections` | Protection check | Android and iOS | MIT | Pinning, screenshots, root and jailbreak detection, ProGuard or R8 names, PIE, canaries, ARC, encryption, symbols: present, missing or unknown | Unit tests, and scans of two Android and three iOS practice apps |
| `secrets` | Secret scanner | Android, iOS, any file | MIT | Keys, tokens, private keys, credentials in URLs and high-entropy strings in every file | Unit tests, and real scans on all four systems |
| `signing` | Signing check | Android and iOS | MIT | APK signature schemes v1 to v4, debug certificate, provisioning profile dates and entitlements | Unit tests, and real scans on all four systems |
| `techstack` | Technology detection | Android and iOS | MIT | Framework, SDK levels, CPU architectures, permissions and library versions | Unit tests, and real scans on all four systems |
| `extract` | Information extractor | Android, iOS, any file | MIT | Passwords, PIN codes, encryption keys, names, mail addresses, phone numbers, domains, IPs and URLs, sorted | Unit tests, and real scans on all four systems |

### 2. Static tools

| Phase | Tool | Platform | License | What it does | Verified |
|---|---|---|---|---|---|
| `apktool` | [Apktool](https://github.com/iBotPeaches/Apktool) | Android | Apache-2.0 | Decode the manifest, resources and smali | Ran on all four systems |
| `jadx` | [JADX](https://github.com/skylot/jadx) | Android | Apache-2.0 | Decompile to Java source for the scanners that follow | Ran on all four systems |
| `apksigner` | [apksigner](https://developer.android.com/tools/apksigner) | Android | Apache-2.0 | Verify the APK signature and read its certificate | Ran on all four systems |
| `apkid` | [APKiD](https://github.com/rednaga/APKiD) | Android | GPL-3.0 or commercial | Identify packers, obfuscators and anti-analysis code | Ran on all four systems |
| `radare2` | [radare2](https://github.com/radareorg/radare2) | Android and iOS | LGPL-3.0 | Binary protections in native libraries and the iOS executable | Ran on an APK with native libraries, and on the IPA on all four systems |
| `quark` | [Quark-Engine](https://github.com/quark-engine/quark-engine) | Android | GPL-3.0 | Score suspicious behaviour against a rule set | Ran on all four systems |
| `mobsfscan` | [mobsfscan](https://github.com/MobSF/mobsfscan) | Android | LGPL-3.0 | Source rules for crypto, WebView, SQL, logging and TLS mistakes | Ran on all four systems |
| `trufflehog` | [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Android and iOS | AGPL-3.0 | Over 800 credential detectors, without contacting any provider | Ran on all four systems |
| `ohmyg0sh` | [ohmyg0sh](https://github.com/mathtechstudio/ohmyg0sh) | Android | MIT | Credential patterns for cloud, payment and developer services | Ran in Docker on the Ubuntu 24.04 development machine |
| `apkhunt` | [APKHunt](https://github.com/Cyber-Buddy/APKHunt) | Android | GPL-3.0 | Static checks mapped to OWASP MASVS groups | Ran on all four systems |
| `androbugs` | [AndroBugs](https://github.com/AndroBugs/AndroBugs_Framework) | Android | GPL-3.0 | Classic vulnerability vectors (unmaintained since 2015, needs Python 2, runs in Docker) | Ran in Docker on the Ubuntu 24.04 development machine |
| `stacoan` | [StaCoAn](https://github.com/vincentcox/StaCoAn) | Android | MIT | Keyword triage with a browsable source tree (unmaintained) | Ran on all four systems |
| `retire` | [Retire.js](https://github.com/RetireJS/retire.js) | Android and iOS | Apache-2.0 | JavaScript libraries with known vulnerabilities in hybrid apps and web pages | Ran on an APK with jQuery 2.1.4 and AngularJS 1.5.0 added |
| `ipsw` | [ipsw](https://github.com/blacktop/ipsw) | iOS | MIT | Entitlements and Objective-C headers of the executable (class-dump on Linux) | Ran on all four systems |
| `rcodesign` | [rcodesign](https://github.com/indygreg/apple-platform-rs) | iOS | MPL-2.0 | Who signed the app and with which hashes (codesign on Linux) | Ran on all four systems |

### 3. MobSF

| Phase | Tool | Platform | License | What it does | Verified |
|---|---|---|---|---|---|
| `mobsf` | [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) | Android and iOS | GPL-3.0 | Broad static analysis on a MobSF server | Ran against a MobSF 4.7.2 server, APK and IPA |

### 4. Outside services, off until you pass `--online`

| Phase | Tool | Platform | License | What it does | Verified |
|---|---|---|---|---|---|
| `virustotal` | [VirusTotal](https://docs.virustotal.com/reference/overview) | Android and iOS | commercial service | What about 70 antivirus engines say about the file | Stand-in server only; never the real service |
| `koodous` | [Koodous](https://docs.koodous.com) | Android | commercial service | Community malware verdict for the APK, by hash only | Stand-in server only; never the real service |
| `pithus` | [Pithus](https://github.com/Pithus/bazaar) | Android | AGPL-3.0 | Community threat intelligence for the APK | Stand-in server only; never the real service |
| `osv` | [OSV](https://osv.dev) | Android | Apache-2.0 | Known vulnerabilities in the libraries the app declares; sends their names, not the file | Stand-in server only; never the real service |

### 5. On a device, only with `--dynamic` and a confirmed device

| Phase | Tool | Platform | License | What it does | Verified |
|---|---|---|---|---|---|
| `install-app` | Install on device | Android | MIT | Put the app on the device if it is not there yet | Ran on an emulated rooted Android 9 |
| `frida` | [Frida](https://github.com/frida/frida) | Android and iOS | wxWindows Library Licence 3.1 | Watch cryptography, storage, web views and network calls while you use the app | Ran on an emulated rooted Android 9. iOS: fake device only |
| `mitmproxy` | [mitmproxy](https://github.com/mitmproxy/mitmproxy) | Android | MIT | Record the app's traffic, with certificate pinning bypassed through Frida | Ran on an emulated rooted Android 9, with two kinds of pinning bypassed |
| `objection` | [objection](https://github.com/sensepost/objection) | Android and iOS | GPL-3.0 | List the app's folders, live components and key store entries | Ran on an emulated rooted Android 9. iOS: fake device only |
| `drozer` | [Drozer](https://github.com/WithSecureLabs/drozer) | Android | BSD-3-Clause | Probe exported components and content providers from another app's point of view | Ran on an emulated rooted Android 9 |
| `device-storage` | Storage on device | Android | MIT | Look for credentials in the app's private files and in the system log | Ran on an emulated rooted Android 9 |
| `rms` | [RMS](https://github.com/m0bilesecurity/RMS-Runtime-Mobile-Security) | Android and iOS | GPL-3.0 | Open the Runtime Mobile Security web interface and wait while you explore by hand | Ran on an emulated rooted Android 9. iOS: fake device only |
| `bagbak` | [bagbak](https://github.com/ChiChou/bagbak) | iOS | MIT | Copy the decrypted app from the jailbroken device, because App Store copies are encrypted | Installed; the scan ran only against a fake device |

### 6. Advanced, off until you pass `--enable`

| Phase | Tool | Platform | License | What it does | Verified |
|---|---|---|---|---|---|
| `ghidra` | [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Android and iOS | Apache-2.0 | Disassemble the native libraries or the iOS executable | Ran Ghidra 12.2 on an APK and an IPA |
| `mariana-trench` | [Mariana Trench](https://github.com/facebook/mariana-trench) | Android | MIT | Follow untrusted input to dangerous calls, using the APK and the JADX source | Ran on an APK. The installer's download of android.jar was not tested |
| `appshark` | [Appshark](https://github.com/bytedance/appshark) | Android | Apache-2.0 | Data-flow rules for zip slip, intent redirection, provider traversal and more | Ran on an APK |
| `ida` | [IDA Pro](https://hex-rays.com/ida-pro) | Android and iOS | proprietary | The same with your own licensed copy of IDA Pro | Fake program only; no licence available |
| `appsweep` | [AppSweep](https://appsweep.guardsquare.com) | Android and iOS | proprietary service | Upload the app to your own Guardsquare AppSweep account | Fake program only; no account available |

iOS support (step 7 of the build order) is not a separate group. It is `ipsw`, `rcodesign` and `bagbak` plus every phase
above that lists iOS.

## Licenses

Argus itself is MIT. Several tools it runs are GPL-3.0 or AGPL-3.0: MobSF, Quark-Engine, APKHunt, AndroBugs, objection, RMS,
APKiD, TruffleHog and Pithus. **None of their code is copied into this repository**, so nothing forces Argus to change
license. These rules keep it that way:

- A tool is started as a separate program, or reached over HTTP. It is never imported into Argus.
- APKHunt 2 has no command line, so `data/apkhunt_driver.py` starts its scan inside APKHunt's own Python environment and
  process. Anyone who ships that driver together with APKHunt as one product should read the GPL first.
- The Frida scripts in `src/argus_mobile/data/frida` were written for Argus. Public pinning scripts were not copied,
  because the best-known ones are AGPL-3.0 or have no license.
- If a pull request bundles GPL code, the whole project has to become GPL. Please do not do that by accident.

**Commercial tools are never bundled, downloaded or assumed to be licensed.** IDA Pro is used only if you installed it and
enabled the phase. AppSweep needs your own account and API key. VirusTotal and Koodous are services with their own terms;
the free VirusTotal API is not for commercial use.

## Corrections to the requirements

The [SRS](SRS.md) was checked against each project. These entries turned out differently:

| Tool | SRS said | What was found |
|---|---|---|
| Appshark | Made by Google, mostly needs source | Made by ByteDance. Works on a bare APK. Needs Java 11 |
| Mariana Trench | Needs source | Works on a bare APK if it also gets `android.jar`; JADX output adds line references |
| AndroBugs | Apache-2.0, last active around 2019 | GPL-3.0, last commit 2015, Python 2 only. Argus runs it in Docker |
| APKHunt | Go command | Version 2 is a Python web app and has no command line |
| Quark-Engine | AGPL-3.0 | GPL-3.0 |
| objection | BSD-3-Clause | GPL-3.0 |
| RMS | MIT | GPL-3.0. Listens on every network interface by default; Argus limits it to this computer |
| class-dump, codesign on Linux | radare2 as a stand-in | `ipsw` and `rcodesign` do both on Linux |

## Added beyond the requirements

mobsfscan, TruffleHog, APKiD, Retire.js, apksigner, OSV, ipsw, rcodesign and bagbak, plus three phases of Argus's own on a device
and the `argus patch` command.

## Left out

| Name | Why |
|---|---|
| Qualmly Mobile, llm-key-scanner, Droidwatch | No matching project was found. Nothing was invented in their place. The built-in secret scanner and TruffleHog cover key scanning. Each has an open issue asking for a link |
| Vamp Mobile Audit | Not found. The closest real project is [Mobile Audit](https://github.com/mpast/mobileAudit), GPL-3.0, tracked as an issue |
| App Detonator | Not found as a project. The equivalent is MobSF's dynamic analyzer, tracked as an issue |
| APKLab | A Visual Studio Code extension, not a command. Open `artifacts/apktool/decoded` with it after a scan |
| Carcará | Needs macOS |
| Hopper | Commercial, and not integrated. Ghidra or IDA covers the same work |
| otool, jtool2, plutil, codesign, class-dump | macOS programs. `ipsw`, `rcodesign`, radare2 and the built-in plist reader cover them on Linux |
| lldb, Cycript | lldb needs a macOS host for iOS work, and Cycript is abandoned. Frida covers both |
| SSL Kill Switch 2 | Runs on the iPhone. Argus's own Frida script does the same job |
