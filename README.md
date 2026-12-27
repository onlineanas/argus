# Argus: mobile app penetration testing for Android and iOS

[![Tests](https://github.com/onlineanas/argus/actions/workflows/ci.yml/badge.svg)](https://github.com/onlineanas/argus/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/onlineanas/argus?color=0b6e75)](https://github.com/onlineanas/argus/releases) ![Python](https://img.shields.io/badge/python-3.10%2B-0b6e75) ![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Parrot%20%7C%20Ubuntu%20%7C%20Debian-0b6e75) [![License](https://img.shields.io/badge/license-MIT-0b6e75)](LICENSE)

**One APK or IPA in, thirty-odd security tools, one report out.** Argus is an open source mobile application security
scanner for Kali Linux, Parrot OS, Ubuntu and Debian. It runs MobSF, JADX, Apktool, Frida, Quark-Engine, TruffleHog and many more
against one Android or iOS app, adds its own checks, and puts everything into a report you can hand over. Use it from a
console in the style of Metasploit, from scripts, or in your browser.

> **Authorized testing only. You must have explicit permission to test the app.**
> Testing software without permission is a crime in most countries. You are responsible for how you use this tool.

## Quick start

```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/onlineanas/argus.git && cd argus
bash install.sh          # checks your computer, asks, then installs what is missing
```

The same command works on Ubuntu 18.04 to 24.04, Debian 11 and 12, Kali and Parrot, also in a virtual machine and without Python.
Then use Argus in the browser or in the terminal:

```bash
argus-web start          # shows the address, https://localhost:8765, and your password
argus-cli                # the console
```

After a restart, type `argus-web start` again, or `argus-web enable` once to have it start with the computer.
**New to this?** [Getting started](docs/GETTING_STARTED.md) explains every step, sudo, VirtualBox and what to do when a step fails.

```
argus > set TARGET app.apk
argus > run
argus > findings high
argus > loot
```

[![Argus scanning an Android app from its console](docs/demo/argus-console.gif)](docs/CONSOLE.md)

## What it does

- **Static analysis (SAST) of APK and IPA files** with a dozen scanners, on your own computer
- **Finds hardcoded secrets and says what they are**: passwords, PIN codes, private and encryption keys, and keys for Google
  Maps, Firebase, AWS, Stripe and others, with the place in the code
- **Lists what the app gives away**: URLs, domains, IP addresses, mail addresses, phone numbers, user names, certificate pins
- **Shows the app itself**: MD5, SHA-1 and SHA-256, permissions, components, certificate, readable `AndroidManifest.xml` or `Info.plist`
- **Checks the app's protections**: certificate pinning, screenshot blocking, root and jailbreak detection, ASLR, ARC, encryption,
  ProGuard or R8, each shown as present, missing or unknown
- **Finds outdated libraries** with known vulnerabilities, including JavaScript in hybrid apps (Retire.js)
- **Tests on a device**, if you connect one: traffic with certificate pinning bypassed, stored data, exposed components
- **Keeps going.** Each tool has a time limit. If one fails, Argus tries another way, then moves on and says so in the report
- **Stays current.** At each start it looks for new releases of MobSF and every other tool, and asks before updating
- **One entry per problem**, however many tools report it, with OWASP Mobile Top 10, MASVS and CWE references

[![The summary of an HTML report](docs/screenshots/report-summary.png)](docs/RESULTS.md)

## In the terminal or in the browser

Both are installed, and use the same tools, keys and settings.

| | Start it with | For |
|---|---|---|
| Command line | `argus-cli`, or `argus` | A console, guided scans, scripts |
| Web version | `argus-web start` | Upload an app in the browser, on this or another computer, and watch the scan |

[![An app's page in the web version](docs/screenshots/web-overview.png)](docs/WEB.md)

## Documentation

| Guide | What is in it |
|---|---|
| **[Getting started](docs/GETTING_STARTED.md)** | From an empty computer or virtual machine to the first report, for beginners |
| [Console](docs/CONSOLE.md) | A first scan, every command and option, scripts |
| [Web version](docs/WEB.md) | Install, start, access from other computers, certificate, MobSF, problems |
| [Command line](docs/USAGE.md) | Scans without questions, settings, exit codes, API keys, MobSF, updates |
| [Reading the results](docs/RESULTS.md) | The report, extracted data, how keys are identified, fields for scripts |
| [Testing on a device](docs/DEVICE.md) | Rooted Android, jailbroken iPhone, pinning bypass, Flutter, patched APKs |
| [When something does not work](docs/TROUBLESHOOTING.md) | Python, Java, Docker, proxies, failing tools |
| [Tools and licenses](docs/TOOL_MATRIX.md) | Every tool, its license, and how far it was verified |
| [What was tested](docs/TESTING.md) | Real runs per system and per tool, and what was not run |
| [How it works](docs/ARCHITECTURE.md), [Requirements](docs/SRS.md) | Code overview, design decisions, the full SRS |
| [Contributing](docs/CONTRIBUTING.md), [Changelog](CHANGELOG.md) | Project information |

## Install

`bash install.sh` checks the system, disk, memory, Python and Java first, says what is missing and why, and asks before it installs
system packages. When a step fails, it says what to do and tries again. Do not put `sudo` in front; it asks when it needs it.

| System | Python |
|---|---|
| Kali (rolling), Parrot Security | The system's |
| Ubuntu 22.04 and 24.04, Debian 12 | The system's |
| Ubuntu 18.04 and 20.04, Debian 11 | Too old there, so Argus gets its own. The system's is not changed |

These options add more:

| Option | Adds |
|---|---|
| `--dynamic` | Frida, objection, mitmproxy, Drozer, RMS, bagbak |
| `--docker` | MobSF, ohmyg0sh, AndroBugs, which run in Docker |
| `--advanced` | Ghidra, Appshark, Mariana Trench, Retire.js (about 1.5 GB) |
| `--all` | All of the above |
| `--minimal` | Only Argus. Its built-in checks need nothing else. For small virtual machines |
| `--yes` | Asks nothing |
| `--dry-run` | Shows what would happen and changes nothing |
| `--uninstall` | Removes Argus and its tools |

Each tool goes into its own folder under `~/.local/share/argus`, so tools cannot break each other or your system's Python.
Running the script again is safe. `argus update` installs new releases, and `argus doctor --fix` repairs broken tools.

## Usage

```bash
argus                                                   # the console
argus scan app.apk                                      # guided: asks a few questions, then scans
argus scan app.ipa --authorized --non-interactive       # no questions, for scripts
argus scan app.apk --skip quark,stacoan --timeout 300   # leave phases out, limit the rest
argus scan app.apk --only misconfig,secrets             # just the built-in checks
argus scan app.apk --enable ghidra,appshark             # add slow, deep phases
argus scan app.apk --dynamic                            # also on a rooted device or emulator
argus scan app.apk --online                             # also VirusTotal and others, with your keys
argus scan app.apk --resume argus-results/com.example-… # continue an interrupted run
argus patch app.apk --gadget                            # signed test copy without certificate pinning
```

The exit code is 0 when nothing at or above `--fail-on` (default `high`) was found, 2 when something was, and 1 when the
scan could not start.

## What is included

| Group | Phases | Default |
|---|---|---|
| Built-in | Misconfiguration check, secret scanner, signing check, technology detection, information extractor, protection check | On |
| Android static | Apktool, JADX, apksigner, APKiD, radare2, Quark-Engine, mobsfscan, TruffleHog, ohmyg0sh, APKHunt, AndroBugs, StaCoAn, Retire.js | On if installed |
| iOS static | ipsw (class-dump and entitlements), rcodesign, radare2, TruffleHog, Retire.js | On if installed |
| MobSF | Static analysis of APKs and IPAs on your own server (`argus mobsf start`) | On with a key |
| Outside services | VirusTotal, Koodous, Pithus, OSV | Off, `--online` |
| Device | Install, Frida, mitmproxy, objection, Drozer, storage check, RMS, bagbak | Off, `--dynamic` |
| Advanced | Ghidra, Mariana Trench, Appshark, IDA Pro (your license), AppSweep (your account) | Off, `--enable` |

[TOOL_MATRIX.md](docs/TOOL_MATRIX.md) lists all 39 phases with licenses. Two of them, IDA Pro and AppSweep, are
**commercial** and never bundled or downloaded. The antivirus services are commercial too. You can add your own command
line tool in the settings file without writing code.

The built-in checks look for, among others:

- **Android**: debuggable, cleartext traffic, backups, exported components without a permission, a missing or low minimum
  SDK, a network configuration that trusts user certificates, debug or v1-only signing
- **iOS**: App Transport Security exceptions, file sharing, URL schemes, `get-task-allow`, expired or development profiles
- **Both**: API keys, tokens, private keys, passwords in URLs and high-entropy strings in every file, and the framework,
  such as Flutter or React Native

## Reports

Every run writes Markdown, HTML, JSON and SARIF. Secrets are shortened in the reports unless you add `--no-redact`. Here is
a [sample report](docs/sample-report/report.md) of InsecureBankv2, a deliberately vulnerable app.
[Reading the results](docs/RESULTS.md) explains each part.

![Extracted data, sorted, with what each value is](docs/screenshots/report-data.png)

The `artifacts` folder next to the report holds what the tools wrote themselves: decompiled source, raw results and, after
a device run, captured traffic. **It is not redacted.** Treat the folder like the app itself.

## Privacy

At each start Argus asks GitHub, PyPI and npm for the latest versions of its tools. That request holds the tools' names and
nothing about you or your apps. `set UPDATES never`, or `updates: never` in the settings, turns it off, and `--offline` skips it.

Nothing about an app leaves your computer by default. `--online` lets it look up the app's hash, and the names of its libraries, at the
services you gave a key for and, without a key, at OSV. The file itself is uploaded only if you also pass `--allow-upload`. AppSweep only
works by uploading, so it needs `--online`, `--allow-upload`, `--enable appsweep` and a key.

## Limits worth knowing

- **iOS from Linux is static analysis plus remote control.** There is no iOS simulator on Linux. Device phases need your own
  jailbroken iPhone or iPad on USB, and that part has not been tried on real hardware yet.
- App Store IPAs are encrypted, so most tools see little until bagbak copies a decrypted app from a jailbroken device.
- Flutter apps ignore the system proxy. Pinning can be bypassed, but the traffic must be routed to the proxy by you.
- A clean report does not mean a safe app, and matches need a person to confirm them.

## License

[MIT](LICENSE). The tools Argus runs keep their own licenses, and no GPL code is included in this repository. See
[Tools and licenses](docs/TOOL_MATRIX.md#licenses).
