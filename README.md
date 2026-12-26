# Argus: guided mobile app penetration testing for Kali Linux, Parrot OS and Ubuntu

[![Tests](https://github.com/onlineanas/argus/actions/workflows/ci.yml/badge.svg)](https://github.com/onlineanas/argus/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-0f6e74) ![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Parrot%20%7C%20Ubuntu%2022.04%2B-0f6e74) [![License](https://img.shields.io/badge/license-MIT-0f6e74)](LICENSE)

**One APK or IPA in, thirty-odd security checks, one report out.** Argus is an open source command line tool. It is
guided: you answer a few questions, and it decompiles the app, looks for secrets and misconfigurations, runs known
scanners, and can watch the app on a test device with certificate pinning bypassed. Every phase has a time limit. A phase
that fails, times out or is turned off is skipped, and the report says why.

> **Authorized testing only. You must have explicit permission to test the app.**
> Testing software without permission is a crime in most countries. You are responsible for how you use this tool.

## Quick start

```bash
git clone https://github.com/onlineanas/argus.git && cd argus
./install-kali.sh        # or ./install-ubuntu.sh, or ./install-parrot.sh
argus
```

[![A guided Argus scan in the terminal](docs/demo/argus-demo.gif)](docs/demo/argus-demo.cast)

## In the terminal or in the browser

The installer asks which you want. Both use the same tools, keys and settings.

| | Start it with | For |
|---|---|---|
| Command line | `argus-cli` or `argus` | Guided scans, a console, scripts |
| Web version | `argus-web` | Upload an app in the browser, on this or another computer, and watch the scan |

[![An app's page in the web version](docs/screenshots/web-overview.png)](docs/WEB.md)

## Documentation

| Guide | What is in it |
|---|---|
| [Web version](docs/WEB.md) | Install, start, access from other computers, certificate, MobSF, problems |
| [Usage](docs/USAGE.md) | Every question and option, settings, exit codes, API keys, MobSF |
| [Testing on a device](docs/DEVICE.md) | Rooted Android, jailbroken iPhone, pinning bypass, Flutter, patched APKs |
| [Tools and licenses](docs/TOOL_MATRIX.md) | Every tool, its license, and how far it was verified |
| [What was tested](docs/TESTING.md) | Real runs per system and per tool, and what was not run |
| [How it works](docs/ARCHITECTURE.md) | Code overview and design decisions |
| [Requirements](docs/SRS.md) | The full SRS, with what changed while building |
| [Contributing](docs/CONTRIBUTING.md), [Changelog](CHANGELOG.md) | Project information |

## Install

| System | Command | Tested on |
|---|---|---|
| Kali Linux (rolling) | `./install-kali.sh` | Python 3.14 |
| Ubuntu 22.04 and 24.04 | `./install-ubuntu.sh` | Python 3.10 and 3.12 |
| Parrot Security | `./install-parrot.sh` | Python 3.13 |

The first install took 3 to 5 minutes in our tests with `--dynamic`. These options add more:

| Option | Adds |
|---|---|
| `--dynamic` | Frida, objection, mitmproxy, Drozer, RMS, bagbak |
| `--docker` | MobSF, ohmyg0sh, AndroBugs, which run in Docker |
| `--advanced` | Ghidra, Appshark, Mariana Trench (about 1.5 GB) |
| `--all` | All of the above |
| `--cli`, `--web`, `--both` | Choose the command line, the web version or both without being asked |
| `--minimal` | Only Argus. Its built-in checks need nothing else |
| `--dry-run` | Shows what would happen and changes nothing |

Each tool goes into its own folder under `~/.local/share/argus`, so tools cannot break each other or your system's Python.
Running the script again is safe. `argus versions` compares what you have with the latest releases, and
`argus install --update` updates.

## Usage

```bash
argus                                                   # guided
argus scan app.apk                                      # guided, file already chosen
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
| Built-in | Misconfiguration check, secret scanner, signing check, technology detection | On |
| Android static | Apktool, JADX, apksigner, APKiD, radare2, Quark-Engine, mobsfscan, TruffleHog, ohmyg0sh, APKHunt, AndroBugs, StaCoAn | On if installed |
| iOS static | ipsw (class-dump and entitlements), rcodesign, radare2, TruffleHog | On if installed |
| MobSF | Static analysis of APKs and IPAs on your own server (`argus mobsf start`) | On with a key |
| Outside services | VirusTotal, Koodous, Pithus, OSV | Off, `--online` |
| Device | Install, Frida, mitmproxy, objection, Drozer, storage check, RMS, bagbak | Off, `--dynamic` |
| Advanced | Ghidra, Mariana Trench, Appshark, IDA Pro (your license), AppSweep (your account) | Off, `--enable` |

[TOOL_MATRIX.md](docs/TOOL_MATRIX.md) lists all 36 phases with licenses. Two of them, IDA Pro and AppSweep, are
**commercial** and never bundled or downloaded. The antivirus services are commercial too. You can add your own command
line tool in the settings file without writing code.

The built-in checks look for, among others:

- **Android**: debuggable, cleartext traffic, backups, exported components without a permission, a missing or low minimum
  SDK, a network configuration that trusts user certificates, debug or v1-only signing
- **iOS**: App Transport Security exceptions, file sharing, URL schemes, `get-task-allow`, expired or development profiles
- **Both**: API keys, tokens, private keys, passwords in URLs and high-entropy strings in every file, and the framework,
  such as Flutter or React Native

## Reports

Every run writes Markdown, and HTML, JSON and SARIF if you want them. Secrets are redacted in the reports unless you add
`--no-redact`. Here is a [sample report](docs/sample-report/report.md) of InsecureBankv2, a deliberately vulnerable app.

![HTML report with numbered notes](docs/screenshots/html-findings.png)

![Phase table with reasons](docs/screenshots/html-phases.png)

The `artifacts` folder next to the report holds what the tools wrote themselves: decompiled source, raw results and, after
a device run, captured traffic. **It is not redacted.** Treat the folder like the app itself.

## Privacy

Argus sends nothing anywhere by default. `--online` lets it look up the app's hash, and the names of its libraries, at the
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
