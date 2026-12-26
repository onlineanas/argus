# Software requirements specification

This is the full specification Argus was built from, written under the working name GhostMobile. Nothing was left
out, and the requirements below are unchanged. What turned out differently while building is listed first.

The request also linked a published version of the SRS. That page could not be opened while building, so this text, which
was included in the request, is the one that was used.

## Changes made while building

| Requirement | Now |
|---|---|
| Name | Argus. The command is `argus`, with `argus-mobile` as a second name because Debian has another `argus` |
| Section 3 | Several facts about tools were corrected. See [TOOL_MATRIX.md](TOOL_MATRIX.md#corrections-to-the-requirements) |
| Section 3.1, Mariana Trench and Appshark | Both work on a bare APK, so they are real phases, off by default |
| Section 4, first questions | Argus asks for APK or IPA first and lets you skip, as requested separately |
| FR-10 | SARIF was added as a fourth report format, for code scanning tools |
| FR-11 | Also reads the signer's name and flags debug certificates |
| Section 1.2, no web dashboard | Asked for later and added as a second way to use the same engine. See [WEB.md](WEB.md) |
| Section 13, open questions | Name: Argus. License: MIT. Unverified tools: left out, with an issue for each |
| Second specification ("MobileStatic") | Used for exit codes, resume, SARIF and its test cases. Its static-only scope was not adopted. See [ARCHITECTURE.md](ARCHITECTURE.md#decisions) |

GhostMobile — Guided Mobile Application Penetration Testing Orchestrator (CLI)

Working codename only — pick a final name before publishing, to avoid confusion with the web-recon tool that inspired this one.

Version 0.1 (draft) · Prepared from the request to build an open-source, guided, command-line mobile app pentest orchestrator for Android (APK) and iOS (IPA), modeled on the phased/guided/single-report pattern of ghost-recon, running natively on Kali Linux, Ubuntu, and Parrot OS.

## 1. Introduction

### 1.1 Purpose

This document specifies the requirements for a CLI tool that orchestrates ~20–30 existing, mostly open-source, mobile security tools plus two built-in checks, against a single APK or IPA file supplied by the user. It does not reinvent static/dynamic analysis — it automates the workflow a human pentester already follows manually: decompile, scan for secrets and misconfigurations, run known scanners, optionally attach a device for dynamic/SSL-pinning-bypass work, and collapse everything into one report.

### 1.2 Scope

- In scope: a guided CLI wizard; a phase-based execution engine with per-phase timeouts and skip/disable logic; adapters for the requested tools (where they genuinely exist and are installable on Linux); two built-in static checks (misconfiguration detector, secret scanner); a single consolidated report (Markdown/HTML/JSON); version-freshness checks; install-time guidance for Kali/Ubuntu/Parrot.
- Out of scope (v1): automatic exploitation, building a mobile malware corpus, GUI/web dashboard, Windows/macOS-only tool support beyond what’s noted as a limitation, cloud hosting of the tool itself.
- Legal framing: this is a tool for testing applications the user owns or is explicitly authorized to test, same posture as Metasploit/Burp/MobSF. The CLI must show an authorization confirmation before the first scan of a run (see FR-1).

### 1.3 Definitions / Acronyms

APK (Android package), IPA (iOS app archive), SAST (static analysis), DAST (dynamic analysis), MASVS (OWASP Mobile Application Security Verification Standard), SSL pinning (certificate pinning that blocks MITM proxies unless bypassed), Jailbreak (iOS device root-equivalent), Frida (dynamic instrumentation toolkit used by most of the dynamic tools below).

### 1.4 References

- OWASP Mobile Application Security Testing Guide (MASTG) and MASVS
- ghost-recon-style guided/phased/single-report web pentest pattern (user-supplied inspiration)
- Each tool’s own upstream repository (cited per-tool in Section 3)

### 1.5 Document Overview

Section 2 describes the product at a high level. Section 3 is the research deliverable you asked for: every tool you named, what it actually is, whether it’s real/verifiable/open-source/Linux-friendly, and how it would be integrated. Section 4 specifies the guided workflow. Sections 5–6 are functional and non-functional requirements. Section 7 is architecture. Section 8 is the test plan with concrete test cases. Section 9 is the install/compatibility matrix. Section 10 covers risks and a recommended build order.

## 2. Overall Description

### 2.1 Product Perspective

A single Python-based CLI (ghostmobile scan) that:

1.  Asks a short set of guided questions (APK or IPA? file path? dynamic analysis available? API keys? which phases to skip?).
2.  Validates the file (valid zip, correct magic/structure, extracts package/bundle id).
3.  Runs an ordered list of phases — each phase wraps exactly one external tool or one built-in check — through a central Phase Manager that enforces a timeout and a skip-with-reason policy per phase.
4.  Aggregates every phase’s findings into one Markdown + HTML + JSON report, including a summary table of what ran, what was skipped, and why.

This mirrors the pattern you described in ghost-recon (guided input → many tools → timeouts → one report), re-targeted at a single mobile binary instead of a web host.

### 2.2 Product Functions (summary)

- Guided intake wizard with sensible defaults and an explicit “skip this phase” option per tool.
- File-type detection (APK vs IPA) and platform-specific phase selection.
- Built-in check #1: manifest/plist misconfiguration detector (minSdkVersion, debuggable, cleartext traffic, allowBackup, ATS, exported components, get-task-allow) — no third-party tool required.
- Built-in check #2: hardcoded secret/credential scanner (regex + entropy) across every file in the archive — no third-party tool required.
- Adapters for decompilation/reverse-engineering tools (JADX, Apktool, Ghidra, radare2/rizin, class-dump family, otool/jtool2).
- Adapters for SAST scanners (MobSF, Quark-Engine, AndroBugs, StaCoAn, APKHunt, Mariana Trench, Appshark, ohmyg0sh).
- Adapters for reputation/cloud lookups (VirusTotal, Pithus, Koodous, AppSweep) — each individually skippable and each gated behind an --offline switch.
- Adapters for dynamic/runtime tools (Frida + SSL-pinning bypass scripts, objection, Drozer, mitmproxy, RMS, SSL Kill Switch 2, Frida-iOS-Dump/bagbak) — all gated behind a confirmed device/emulator/jailbreak, never run blind.
- APK/IPA signing detection and (optionally) re-signing for sideload-based dynamic testing.
- Version-freshness check per tool (compares installed version against PyPI/GitHub latest) with graceful offline fallback.
- Single consolidated report with per-phase status: success / failed / timeout / skipped / disabled, and a reason string for every non-success phase.

### 2.3 User Classes

- Mobile AppSec pentesters / bug bounty hunters (primary).
- Internal AppSec/DevSecOps engineers doing pre-release checks.
- Students/researchers learning the OWASP MASTG workflow.

### 2.4 Operating Environment

- Primary targets: Kali Linux (rolling), Ubuntu 22.04/24.04 LTS, Parrot Security OS — all Debian-based, so one apt-based install path covers all three with only cosmetic differences (Kali/Parrot ship several tools, e.g. apktool, already).
- Python 3.10+, Java 11+ (JADX/Apktool/APKHunt’s dex2jar dependency), Go 1.20+ (APKHunt), Dart SDK or Docker (ohmyg0sh), adb + Android platform-tools, optionally an Android emulator (Genymotion/AVD) or rooted device for dynamic phases.
- iOS limitation (important, see §10.1): Linux cannot run Xcode, the iOS Simulator, class-dump, otool, Hopper, lldb, or codesign the way macOS does. On Kali/Ubuntu/Parrot, iOS support is realistically static-only (unzip the IPA, parse Info.plist/Mach-O headers with radare2/rizin or a Python Mach-O parser, run the secret scanner) plus remote dynamic control of a jailbroken iPhone/iPad or a macOS+Corellium box over SSH/USB (Frida, objection, RMS, SSL Kill Switch 2 and friends all talk to the device, not to the Linux host’s OS). The SRS treats this explicitly rather than pretending otherwise.

### 2.5 Constraints

- Must not phone home or exfiltrate the target binary/secrets to any network service without the user opting in per-phase (VirusTotal, Pithus, Koodous, AppSweep, MobSF Cloud all require explicit consent + API key).
- Must not silently continue past a crashing/hanging tool: every phase has a hard wall-clock timeout (SIGALRM-based backstop in addition to the subprocess’s own timeout).
- Must track licensing per tool so the project can honestly call itself “open source” (several requested tools are commercial — IDA Pro, Hopper, Guardsquare AppSweep’s SaaS tier — and must be presented as optional/BYO-license integrations, not bundled).

### 2.6 Assumptions & Dependencies

- The user has (or will obtain) legal authorization to test the target app.
- Dynamic phases assume the user already has a rooted Android device/emulator or a jailbroken iOS device reachable from the host; the tool detects and reports this rather than attempting to root/jailbreak anything itself.
- Internet access is available for version checks and any cloud-lookup phases the user opts into; the tool runs fully offline otherwise.

## 3. Research Findings: Tool-by-Tool Feasibility

Every tool you listed was checked for: does it exist as named, is it open source, does it run on Linux, how would it be invoked (CLI/API/library), and whether it needs a live device. Where a name could not be verified, that is stated plainly rather than guessed.

### 3.1 Android tools

| Tool | Real / Verified | License | Linux-native | Needs device | Integration | Notes |
|---|---|---|---|---|---|---|
| MobSF | Yes | Open source (GPLv3) + optional cloud | Yes | Optional (dynamic mode) | REST API (/api/v1/*) against a local Docker/pip install | Best “do everything” fallback; can itself run many sub-checks. Static analysis needs no device; dynamic analysis needs an emulator/device. |
| Drozer | Yes | Open source (BSD-ish, MWR/FSecure legacy) | Yes (console), needs Android agent on device | Yes, always | Install drozer console on host, push drozer-agent.apk to a connected device/emulator | Unmaintained upstream for a few years; community forks exist. Entirely dynamic — always a device-gated phase. |
| AppSweep (Guardsquare) | Yes | Freemium SaaS, CLI client is free to use against their cloud | No local engine | No | CLI uploads APK to Guardsquare’s cloud | Must be an explicit, consent-gated, network phase — not “open source” in the sense of running locally. |
| JADX | Yes | Open source (Apache-2.0) | Yes | No | jadx CLI, decompile to Java | Core, reliable, fast. |
| Apktool | Yes | Open source (Apache-2.0) | Yes | No | apktool d | Core; also used internally by other tools (ohmyg0sh/APKHunt use JADX, not Apktool, for their decompile step). |
| Ghidra | Yes | Open source (Apache-2.0, NSA) | Yes | No | Headless analyzer (analyzeHeadless) on native libs (.so) | Valuable for native-library reverse engineering only; heavy, slow — needs a generous timeout or should default to “skip unless native libs present.” |
| IDA Pro | Yes | Commercial | Yes (IDA Pro has a Linux build) | No | Headless idat64 if the user has a license | Must be detected-if-present, never bundled or assumed; disabled by default with a clear “commercial tool not installed” skip reason. |
| APKLab | Yes, but it is a VS Code extension, not a CLI tool | Open source (MIT) | N/A | No | Cannot be shelled out to meaningfully | Recommend omitting as a phase; instead document it as an optional “open the decoded output in VS Code with APKLab” follow-up step after the Apktool/JADX phases. |
| ohmyg0sh | Yes, confirmed | Open source (MIT) | Yes (Dart SDK or Docker image mathtechstudio/ohmyg0sh) | No | CLI ohmyg0sh -f app.apk --json -o out.json (wraps JADX + ~50 regexes for cloud/payment/dev-service keys) | Good complement to the built-in secret scanner — different pattern set and JADX-aware. |
| APKHunt | Yes, confirmed | Open source (GPLv3) | Yes, Linux-only by design | No | go run apkhunt.go -p app.apk, or the newer Docker/web-workbench release (v2.0.0) | Maps findings to OWASP MASVS controls; needs Git+Go (or Docker) and dex2jar/JADX. A great fit since the project already targets Linux. |
| AndroBugs | Yes | Open source (Apache-2.0) | Yes (Python 2 originally; community Python-3 forks exist) | No | androbugs.py -f app.apk | Effectively unmaintained since ~2019 — flag as “best effort / may need a community fork” rather than pin to the dead upstream. |
| Quark-Engine | Yes | Open source (AGPL-3.0) | Yes | No | pip install quark-engine, quark -a app.apk | Active project, rule-based behavior detection (OWASP-style “Quark Script”); good active alternative to AndroBugs. |
| StaCoAn | Yes | Open source (MIT) | Yes | No | python3 stacoan.py app.apk | Cross-platform static-analysis triage tool, Python/Electron UI; headless/CLI mode is what we’d script. |
| Mariana Trench | Yes | Open source (MIT, Meta) | Yes, but build-heavy (needs the Android SDK + a Buck/Bazel-ish build graph for the target app’s source, not just an APK) | No | mariana-trench CLI | Realistically needs source, not just a compiled APK — most black-box pentests only have the APK. Mark as conditional/advanced phase, auto-skipped unless the user supplies a buildable source tree. |
| Appshark | Yes | Open source (Apache-2.0, Google) | Yes (Bazel-based) | No | ./gradlew run / provided scripts, config-driven taint analysis | Also most effective with decompiled/annotated input; heavier setup than JADX/Apktool. Good “advanced” phase. |
| Frida | Yes | Open source (wxWindows-style/custom permissive license) | Yes (host tooling); target is the device | Yes | frida-tools + a bundled SSL-pinning-bypass Gadget/script, frida -U -f &lt;pkg> -l bypass.js | Workhorse of the dynamic phase; also used by objection/RMS/Drozer-replacements under the hood. |
| mitmproxy | Yes | Open source (MIT) | Yes | Needs device configured to use the proxy + its CA installed | mitmdump -s capture_addon.py for N seconds while the user drives the app | Entirely dynamic; the Network Security Config check in the built-in misconfig phase tells the user in advance whether this will even see cleartext traffic. |
| VirusTotal | Yes | Public API, free tier rate-limited | N/A (cloud) | No | POST /files with API key | Consent + API-key gated network phase. |
| App Detonator | Could not independently verify a standalone open-source project by this exact name | Unknown | Unknown | Likely yes | — | Closest confirmed concept is MobSF’s own built-in “dynamic analyzer” (emulator-based). Recommend treating “App Detonator” as an alias for MobSF’s dynamic analysis phase rather than a separate integration, unless you can point to a specific repo. |
| Pithus | Yes | Open source platform + free public API | N/A (cloud, self-hostable) | No | REST API upload/lookup | Consent + optional self-hosted instance gated network phase. |
| Koodous | Yes (long-running community APK-analysis platform) | Free API with registration | N/A (cloud) | No | REST API | Same consent-gated pattern as VirusTotal/Pithus. |

### 3.2 iOS tools

| Tool | Real / Verified | License | Runs on Linux? | Notes |
|---|---|---|---|---|
| Carcará | Yes, confirmed (pip install carcara-sec) | Open source | No — explicitly macOS-primary; it wraps Frida/objection/SSH/provisioning-profile management for a connected iOS device | Would have to run from a macOS control box; Linux can at best SSH into the same jailbroken device directly. |
| “Vamp Mobile Audit” | Not found under that exact name. Closest real match: Mobile Audit (mpast/mobileAudit), a free, Docker-based Android (not iOS) SAST + VirusTotal-integration tool | Open source, free | Yes (Docker) | Recommend substituting the verified Mobile Audit project and dropping “Vamp” from the name unless you have a specific link to what you meant. |
| class-dump / class-dump-z / class-dump-ng | Yes | Open source | No — Mach-O/Objective-C-runtime tools are macOS-native | On Linux, closest equivalent is parsing the Mach-O with radare2/rizin; output is less complete than native class-dump. |
| Hopper Disassembler | Yes | Commercial | macOS/Linux GUI build exists, but license is paid | Detect-if-present, never bundled. |
| IDA Pro | (see above) | Commercial | Yes | Shared with Android section. |
| Ghidra | (see above) | Open source | Yes | Can load Mach-O binaries directly; a genuinely good cross-platform iOS static option on Linux. |
| radare2 / rizin | Yes | Open source | Yes | Primary iOS static engine for the Linux build of this tool — parses Mach-O, iOS binaries, entitlements, strings. |
| otool / jtool2 | Yes | otool is Apple/macOS-only; jtool2 is a 3rd-party reimplementation, also mainly macOS | No (practically) | Use radare2/rizin as the Linux substitute. |
| plutil / codesign | Yes | macOS system tools | No | Linux substitute: Python’s plistlib (already used in the built-in misconfig check) for plist parsing; signature/entitlement inspection via radare2 or a Python ASN.1/CMS parser for embedded.mobileprovision. |
| ipsw | Yes (blacktop/ipsw) | Open source | Yes | Useful for firmware-level work, less central to app pentesting, optional phase. |
| IPA Secret Scanner | Generic description, not a single named project found | — | — | Satisfied by the project’s own built-in secret scanner, which already runs against IPA contents the same way it does APKs — no external tool needed. |
| Qualmly Mobile | Could not verify — no matching open-source project found | — | — | Recommend dropping unless you can supply a link. |
| llm-key-scanner | Could not verify as a packaged tool under this name. Found adjacent academic work (secret-detection-with-LLMs research) and unrelated “llm” CLI tooling, but nothing matching this name | — | — | If you want an LLM-assisted secret pass, that’s better built as an optional, explicitly-consented phase that calls the Claude/OpenAI API on extracted strings, not an unverified third-party binary. |
| Manual strings + grep | Yes (technique, not a tool) | — | Yes | Already effectively covered by the built-in secret scanner + an optional raw strings-and-grep artifact dump for manual follow-up. |
| otool-based manual checks | (see otool above) | — | No | Linux substitute via radare2, as above. |
| Frida | (see above) | Open source | Host yes, target is the device | Same binary works against jailbroken iOS over usbmux/network. |
| Droidwatch | Could not verify a project by this name | — | — | Possibly confused with an Android (not iOS) monitoring concept; recommend dropping unless clarified. |
| Pithus | (see above) | Open source | Cloud | Accepts IPAs as well as APKs. |
| RMS (Runtime Mobile Security) | Yes, confirmed | Open source (MIT) | Yes (it’s a Frida-based web UI that runs on the host and talks to the device) | Good dynamic phase: wraps common Frida scripts (SSL pinning, root/jailbreak detection bypass, crypto hooking) behind one UI/API. |
| lldb / Cycript | lldb yes; Cycript is effectively abandoned/unmaintained | lldb open source (LLVM) | lldb: only meaningfully useful against a macOS/iOS target process; Cycript: do not rely on it in 2026 | Recommend lldb-over-debugserver only if a macOS control box is available; otherwise skip. |
| SSL Kill Switch 2 | Yes | Open source | Installed on the jailbroken device (via Cydia/Sileo), not on the Linux host | Host just triggers/confirms it’s active before the mitmproxy-equivalent phase. |
| Frida-iOS-Dump / bagbak | Yes | Open source | Host side yes, needs a jailbroken device to pull decrypted IPAs from | Use for getting a decrypted binary before static analysis, if the user only has an on-device app, not a distributable IPA. |
| objection | Yes (Sensepost) | Open source (BSD-3-Clause) | Yes | Frida-based, runs great from Linux against either a rooted Android device or a jailbroken iOS device — one of the most host-OS-agnostic dynamic tools in the whole list. |
| plutil / codesign / Info.plist review | (see above) | — | plutil/codesign no, Info.plist review yes via Python | Covered by the built-in misconfig check. |

### 3.3 Net takeaway from the research

- Android: essentially everything you listed is real, mostly open source, and Linux-friendly. A few (AppSweep, VirusTotal, Pithus, Koodous) are cloud/API services, not local engines, so they must be consent-gated, not silently run. Mariana Trench and Appshark want source code or a heavy build graph more than a bare APK, so they should be optional “advanced” phases that auto-skip when their preconditions aren’t met, with the reason stated.
- iOS: about half the list is macOS/device-native and cannot run as a local engine on Kali/Ubuntu/Parrot. The honest Linux architecture is: static analysis via Python (plistlib, zipfile) + radare2/rizin + Ghidra, and dynamic analysis via Frida/objection/RMS/SSL-Kill-Switch-2 driving a separate jailbroken device, never “running iOS tooling on Linux” in the way Android tooling runs on Linux.
- Unverifiable names (Carcará’s niche status aside, which is real): “Vamp Mobile Audit,” “Qualmly Mobile,” “llm-key-scanner,” “Droidwatch,” and “App Detonator” as a standalone project could not be confirmed. The SRS treats them as either mapped to a real, close equivalent, or explicitly dropped pending a link, rather than silently fabricating an integration for something that may not exist.

## 4. Guided Workflow Specification

The wizard asks questions only when the answer isn’t already derivable, and always offers a skip:

1.  Target file path — prompt for an APK or IPA path; validate it’s a real zip with the right internal structure before continuing (reject anything else with a clear error, no silent fallback).
2.  Authorization confirmation — “I confirm I am authorized to test this application” (yes/no; no aborts).
3.  Platform — auto-detected from the file (APK → Android, IPA → iOS); only asked if ambiguous.
4.  Dynamic analysis? — “Do you have a rooted Android device/emulator or jailbroken iOS device connected right now?” If no, every kind=dynamic phase is pre-marked SKIPPED with that reason, and the user is never asked device-specific follow-ups.
5.  Network-dependent phases — “Allow phases that upload data to external services (VirusTotal, Pithus, Koodous, AppSweep, MobSF Cloud)?” If no, --offline is set and each is SKIPPED with that reason; if yes, prompt once for each API key the user wants to supply (blank = skip that one tool only).
6.  Per-phase opt-out — a final checklist of every applicable phase (already narrowed by the answers above) so the user can deselect individual tools (e.g., “skip Ghidra, it’s slow”) before the run starts.
7.  Timeouts — accept the sensible default per phase, or override a global default and/or per-phase values.
8.  Report formats — Markdown always generated; HTML and JSON opt-in/out.

No question is asked twice, and every answer narrows rather than re-confirms later choices — consistent with your “skip what’s not needed” requirement.

## 5. Functional Requirements

- FR-1 (Authorization gate): The tool shall refuse to start any phase until the user has explicitly confirmed authorization to test the target.
- FR-2 (Input validation): The tool shall verify the supplied file is a valid zip archive with either AndroidManifest.xml + classes.dex (APK) or Payload/*.app/Info.plist (IPA) at the expected paths before enabling any phase, and shall reject/report clearly otherwise.
- FR-3 (Phase isolation): Each phase shall run as an independent unit; a crash, non-zero exit, or exception in one phase shall never prevent any other phase from running.
- FR-4 (Hard timeout): Every phase shall be bound by a configurable timeout (default per-tool, override via config/CLI flag); on expiry the phase is forcibly terminated and marked TIMEOUT with the elapsed time recorded.
- FR-5 (Skip-with-reason): Any phase not run — because it’s disabled, not applicable to the detected platform, requires a device that isn’t present, requires network access that’s disabled, or its dependency isn’t installed — shall appear in the report as SKIPPED/DISABLED with a specific, human-readable reason (never silently omitted).
- FR-6 (Built-in check #1 — misconfiguration): The tool shall natively (no 3rd-party binary) detect, at minimum: missing/too-low minSdkVersion, android:debuggable="true", android:allowBackup not explicitly false, android:usesCleartextTraffic="true" or its unset-below-API-28 default, Network Security Config trusting user CAs, exported components; and for iOS: NSAllowsArbitraryLoads/ATS exceptions, UIFileSharingEnabled, get-task-allow in the embedded provisioning profile.
- FR-7 (Built-in check #2 — secrets): The tool shall natively scan every file inside the archive for API keys, private key blocks, JWTs, basic-auth URLs, and high-entropy strings, redacting all but a short prefix of any match in the report.
- FR-8 (Plugin interface): Every integrated tool shall conform to one common interface (id, platforms, kind static/dynamic, is_installed(), install_hint(), run(target, config, timeout) returning a structured result) so new tools can be added without touching the phase engine.
- FR-9 (Version check): Before running (or at report time), the tool shall compare each installed tool’s version against its latest published release (PyPI/GitHub/apt as applicable) and flag outdated tools, failing open (i.e., proceeding with the installed version) if the check itself can’t reach the network.
- FR-10 (Consolidated report): The tool shall produce one Markdown report (always) and optionally HTML/JSON, containing: run metadata, authorization confirmation record, a phase status table (tool, status, duration, reason if not successful, version-outdated flag), and a findings list grouped by severity across all phases.
- FR-11 (Signing check): For Android, the tool shall report the APK’s signing scheme(s) (v1/v2/v3/v4) and flag v1-only signing; for iOS, it shall report the provisioning profile’s validity window and entitlements.
- FR-12 (Config persistence): API keys, default timeouts, and per-phase enable/disable choices shall be savable to a local config file so repeat scans don’t re-ask the same questions (while still allowing override per run).

## 6. Non-Functional Requirements

- NFR-1 (Portability): Fresh install on Kali (rolling), Ubuntu 22.04/24.04, and Parrot Security OS (current) shall succeed following one documented procedure per distro, using each distro’s native package manager plus pip/pipx/go/dart/Docker as each tool requires.
- NFR-2 (No silent network egress): No phase that contacts an external service shall run without the explicit per-run or per-config consent described in FR-5/wizard step 5.
- NFR-3 (Resource ceiling): A full run (all applicable static phases) against a typical 50–150 MB APK shall default to an overall wall-clock budget the user can see and adjust up front (sum of per-phase defaults), not an unbounded run.
- NFR-4 (Extensibility): Adding a new tool adapter shall require implementing the single plugin interface (FR-8) and registering it — no change to the phase engine, CLI wizard, or report generator.
- NFR-5 (Honesty about licensing): The project’s own code is open source (recommend MIT or Apache-2.0); the README/report shall clearly mark which integrated tools are themselves commercial (IDA Pro, Hopper, Guardsquare AppSweep’s cloud tier) versus open source, so “open source tool” claims about the orchestrator are not misread as covering every dependency.
- NFR-6 (Secret handling): Any secret the built-in scanner finds shall be redacted in all report formats by default; a --no-redact flag is required to show full matches, for the user’s own later reference.


## 7. System Architecture

Flow: the CLI Wizard builds a run configuration, which is handed to the Phase Manager, which runs an ordered list of phases. Phases fall into four groups: built-in checks (misconfig, secrets); static tools (apktool, jadx, ghidra, radare2, MobSF-static, Quark-Engine, AndroBugs, StaCoAn, APKHunt, ohmyg0sh); network and reputation tools (VirusTotal, Pithus, Koodous, AppSweep) gated behind explicit consent; and dynamic tools (Frida, objection, Drozer, mitmproxy, RMS) gated behind a confirmed device, emulator or jailbreak. Every phase returns a structured result (status, findings, artifacts, duration) that flows into one report generator, which writes the Markdown, HTML and JSON reports.

Key design decisions: one phase equals one tool, so no tool’s failure can affect another, and the Phase Manager is the only component that knows about timeouts, skip logic and ordering. The hard timeout is enforced twice: once inside the tool adapter as a subprocess-level timeout, and once by the Phase Manager as a signal-based backstop, so a tool that ignores its own timeout parameter still gets killed. A declarative registry handles the long tail of tools: well known, verifiable command line tools such as JADX, Apktool, Ghidra, Quark-Engine, Frida, mitmproxy, VirusTotal, MobSF, Drozer, StaCoAn, AndroBugs, APKHunt, ohmyg0sh, Pithus, objection and RMS get hand-written adapters, while commercial or install-heavy tools such as IDA Pro, Hopper, AppSweep, Mariana Trench and Appshark get a generic external-command adapter driven by a small configuration entry naming the binary, the command template, the install hint and a license tag, so the project can cover them without hard-coding brittle assumptions about flags that could not be verified. Names that could not be confirmed as real projects are left out of the registry until a concrete repository link is supplied. Findings are tagged with both the originating tool and a severity level, so the report can show either an everything-this-tool-found view or an everything-high-and-critical-across-all-tools view.

## 8. External Interface Requirements

Command line examples: scanning an APK with defaults; scanning an APK while skipping two slow or consent-needing phases fully offline; scanning an IPA with dynamic analysis against a connected device; overriding the global timeout plus one tool-specific timeout; listing every registered phase with its platform, kind and license tag; and running only the version-freshness check with no scan.

Config file: a per-user YAML file holding the default per-phase timeout in seconds, an offline-only flag, a dynamic-analysis flag, a small map of API keys for VirusTotal, MobSF and Koodous, a list of phase ids disabled by default, and the list of report formats to generate.

Report data model: each run produces a record containing a run id, the target’s platform and package or bundle id, and a list of phase entries. Each phase entry carries the phase id, its terminal status, its duration in seconds, a reason string when the status is not success, and the list of findings it produced. A final summary buckets every finding across every phase by severity, critical, high, medium, low and info, so the top of the report shows one count line before the detail.

## 9. Test Plan

### 9.1 Test case table (representative set)

| ID | Area | Precondition | Steps | Expected result |
|---|---|---|---|---|
| TC-01 | Input validation | Valid APK | Run scan against it | Platform auto-detected as android; package name extracted |
| TC-02 | Input validation | Corrupt zip | Run scan against it | Clear not-a-valid-archive error; no phases start |
| TC-03 | Input validation | Valid IPA | Run scan against it | Platform auto-detected as ios; bundle id extracted |
| TC-04 | Authorization gate | Any valid file | Decline the authorization prompt | Run aborts before any phase starts; nothing written to the run directory |
| TC-05 | Timeout enforcement | A phase stub that sleeps far past its timeout | Run that phase alone with a short timeout | Phase marked TIMEOUT at roughly the configured limit; other phases unaffected |
| TC-06 | Phase isolation | A phase stub that raises an exception | Run the full suite | Failing phase marked FAILED with the exception message; every other phase still completes |
| TC-07 | Skip, platform mismatch | An iOS-only phase, Android target | Run against an APK | Phase marked SKIPPED, reason names the platform mismatch |
| TC-08 | Skip, dynamic gate | Dynamic analysis not enabled | Run the full suite | Every dynamic-kind phase marked SKIPPED with the dynamic-analysis reason, none attempt to find a device |
| TC-09 | Skip, offline gate | Offline mode enabled | Run the full suite | VirusTotal, Pithus, Koodous and AppSweep marked SKIPPED, reason names offline mode |
| TC-10 | Skip, missing dependency | jadx not on PATH | Run the jadx phase | Phase marked SKIPPED with the OS-specific install hint, not FAILED |
| TC-11 | Explicit disable | Ghidra explicitly disabled | Run the full suite | Ghidra marked DISABLED, a status distinct from SKIPPED |
| TC-12 | Built-in check 1 accuracy | A crafted APK with debuggable true, allowBackup unset, and a low minSdkVersion | Run the misconfig phase alone | All three findings present with correct severities |
| TC-13 | Built-in check 1, iOS | A crafted IPA with arbitrary loads allowed and a debuggable provisioning profile | Run the misconfig phase alone | Both findings present, critical severity on the debuggable flag |
| TC-14 | Built-in check 2, secrets | APK containing a fake cloud access key and a private key block | Run the secrets phase alone | Both findings present; evidence redacted to a short prefix |
| TC-15 | Built-in check 2, entropy | APK containing a long random-looking string with no known pattern | Run the secrets phase alone | Flagged as a low-severity high-entropy string, not missed entirely |
| TC-16 | Version check, online | Internet available | Run the version-check command | Each installed tool’s version compared to the latest; outdated ones flagged |
| TC-17 | Version check, offline fallback | No internet reachable | Run the version-check command | Each check reports unknown, the scan still proceeds normally, no crash |
| TC-18 | Report generation, partial run | Some phases succeed, some are skipped, one times out | Generate the report | Every phase appears exactly once with the correct status and reason, across all formats |
| TC-19 | Report generation, redaction default | Secrets phase found a realistic-looking key | Generate the report without disabling redaction | Evidence field shows only a short prefix plus a redaction marker |
| TC-20 | Consent gating | An API key provided for one network tool only | Run the full suite with network phases allowed | That tool’s phase runs; the others with no key configured are marked SKIPPED for that reason |
| TC-21 | Config persistence | Disabled phases and keys saved to the config file | Re-run without repeating the flags | The same disabled phases and keys are honored from the saved config |
| TC-22 | Cross-distro smoke test | Fresh Kali, Ubuntu 24.04, and Parrot virtual machines | Follow the install guide, then run a scan against a small sample APK | Install completes; every built-in phase plus JADX, Apktool, MobSF static mode and Quark-Engine reach a terminal status, none crash the whole run |
| TC-23 | Signing check | APK signed only with the oldest Android signing scheme | Run the signing-aware phase | Flags the outdated signing scheme as a finding |
| TC-24 | Large file handling | A large APK with many assets | Run the secrets phase | Completes within its timeout via file-size and file-count caps, no excessive memory use |
| TC-25 | Generic registry tool | A config-registered tool whose binary is missing | Run that phase | SKIPPED with the configured install hint, exactly like a hand-written adapter |

### 9.2 Test types to automate

Unit tests cover the Phase Manager’s skip, disable and timeout branches using fake tool stubs so they run fast in any CI environment with no real security tools installed; the manifest and plist parser against a small set of hand-crafted fixture APKs and IPAs; and the secrets engine against a fixture archive with known planted secrets and known clean files, to check for false positives as well as misses.

Integration tests, marked slow and skipped in CI unless the tools are present, exercise real apktool, jadx and Quark-Engine invocations against a small, deliberately vulnerable, openly licensed training app built for this purpose.

Compatibility smoke tests run a short script per distribution that follows the install guide end to end in a fresh virtual machine or container and asserts that the version-check command exits cleanly.

## 10. Installation and Compatibility Matrix

| Component | Kali rolling | Ubuntu 22.04 or 24.04 | Parrot Security | Install method |
|---|---|---|---|---|
| Python 3.10 or newer | preinstalled | apt install python3 python3-pip python3-venv | preinstalled | apt |
| Java 11 or newer | apt install default-jdk | same | same | apt |
| adb and platform-tools | apt install android-sdk-platform-tools or Google’s zip | same | same | apt or manual |
| Apktool | apt install apktool, but cross-check freshness with the version-check command | same | same | apt, or the upstream wrapper script for the newest release |
| JADX | distro packages often lag | download the release tarball | same | GitHub release tarball, recommended over apt for freshness |
| Ghidra | manual | manual | manual | download the release zip, unpack, add to PATH |
| Go, for APKHunt | apt install golang-go | same | same | apt |
| Dart SDK or Docker, for ohmyg0sh | apt install docker.io, simplest path | same | same | Docker preferred to avoid Dart SDK version drift |
| MobSF | Docker image, recommended over pip for dependency isolation | same | same | Docker |
| Quark-Engine, AndroBugs, StaCoAn | pip install inside a virtual environment or pipx | same | same | pip or pipx |
| Frida and frida-tools | pip install frida-tools | same | same | pip |
| mitmproxy | apt install mitmproxy or pip | same | same | apt or pip |
| objection | pip install objection | same | same | pip |
| radare2 or rizin | apt install radare2 or rizin | same | same | apt |

General rule: prefer pipx or virtual environments for Python-based tools to avoid system package conflicts, and prefer Docker for MobSF and ohmyg0sh so their own dependency versions do not fight the host’s. The version-check command is what actually tells the user whether an apt-packaged version is stale, since Kali and Parrot’s security tooling repositories do lag some upstream releases.

### 10.1 The iOS caveat, stated plainly

A pure Kali, Ubuntu or Parrot box can do real, useful static iOS analysis: unzip the IPA, read Info.plist, run the secrets scanner, and load the Mach-O binary in Ghidra or radare2. It cannot run Hopper, class-dump, otool, jtool2, Cycript, or lldb against a live iOS process the way macOS can, and it cannot boot an iOS Simulator. Dynamic iOS work such as Frida, objection, RMS, SSL Kill Switch 2 and bagbak is reachable from Linux, but only by talking over USB or network to a separately jailbroken physical iPhone or iPad, or a macOS box, possibly a Corellium virtual device. The Linux host is a remote control point, not the execution environment, and the project’s documentation should say this plainly so users do not expect full iOS coverage from Linux alone.

## 11. Risks, Limitations and Ethical Notes

Authorization is the user’s responsibility. The tool enforces a confirmation step but cannot verify real-world authorization, and its documentation should carry the same posture as other professional pentest tools: for authorized testing only.

The tool names that could not be verified as real projects must not be silently implemented as if confirmed, since doing so would ship broken or fabricated integrations. They should stay as backlog items pending a real link or repository.

Commercial tools such as IDA Pro, Hopper and AppSweep’s cloud tier must never be bundled, auto-downloaded, or assumed licensed; the project should only detect and use them if already present.

Free tiers of VirusTotal and Koodous are rate limited, so repeated runs against the same binary should cache or hash-dedupe lookups rather than resubmitting every time.

Mariana Trench and Appshark expecting buildable source rather than a bare APK is a real gap against the goal of just supplying an APK or IPA, and this limitation should be documented rather than quietly degrading their output.

The secret scanner will never be perfect at either precision or recall, so the report should always describe its hits as candidate matches for manual triage, not confirmed secrets.

## 12. Recommended Build Order

First, the phase engine plus both built-in checks, which have no external dependencies and are fully testable in continuous integration; this alone already satisfies the requirement for two checks of the project’s own. Second, the static core: Apktool, JADX, Quark-Engine, AndroBugs or StaCoAn, APKHunt, ohmyg0sh and radare2 for iOS Mach-O, all real, Linux-native and needing no device. Third, the MobSF integration, static mode first via its API, dynamic mode once an emulator is wired up, since it is the highest coverage for the effort of a single integration. Fourth, the network and reputation tier of VirusTotal, Pithus and Koodous behind the consent gate. Fifth, the dynamic tier of Frida, objection, mitmproxy, Drozer and RMS behind the device gate. Sixth, the advanced and heavier tier of Ghidra headless analysis, Mariana Trench, Appshark, IDA Pro if licensed, and AppSweep, all opt-in with generous timeouts. Seventh, iOS static analysis first, then iOS dynamic analysis against a real jailbroken device last, since it is the least Linux-native part of the whole project. Throughout, report polish, the version-check command, the cross-distribution install scripts and the full test suite should be continuous work rather than a single late step.

## 13. Open Questions

Confirm or drop the handful of tool names that could not be verified, and this document can be updated once real repository links are supplied. Decide on the final project name, ideally with clean distance from the web-recon tool that inspired this one. Decide whether Mariana Trench and Appshark are worth their build-graph complexity for a tool whose main input is a bare APK, or whether they should stay documented but deferred. Pick a license for the project’s own code, noting that bundling any GPL-licensed tool’s code directly rather than shelling out to it as a separate process would force the whole project to that same license.
