# Changelog

## 1.0.4 (2026-12-30)

- MobSF's whole report in the web version: ratings for certificate, network, manifest, code, libraries and more, with links into the decompiled files, possible secrets, and its scan log. No MobSF account or sign-in. Works for earlier scans that included MobSF
- When a scan had no MobSF, its tab says why and what to do
- Secrets that MobSF found are shortened on its tab too, also inside addresses, unless the scan shows secrets in full
- Starting MobSF says when it is downloading and when it is ready, and waits up to five minutes on slow machines

## 1.0.3 (2026-12-27)

Made for people who start from an empty computer or virtual machine.

### Installing

- One command for every system: `bash install.sh`. The old script names still work and do the same
- Ubuntu 18.04 and 20.04 and Debian 11 and 12 are supported next to Ubuntu 22.04 and 24.04, Kali and Parrot
- It first checks the system, disk, memory, Python and Java, lists what is missing or too old with the reason, and asks before it installs
- No Python, or one older than 3.10? Argus gets its own copy, and the system's stays as it is
- When a step fails, the installer repairs common causes by itself and tries again: broken or half-installed packages, damaged package lists, a wrong clock, a full package cache
- If it still fails, the installer says in plain words what to do and waits: Enter tries again, s goes on without it
- Known cures for a full disk, a wrong clock, updates running in the background, broken or expired package sources, a VirtualBox network that is off, and more
- `argus`, `argus-cli` and `argus-web` work in every terminal right away, also for root. Fixes `argus-web: command not found`
- Says so when another program called `argus` is installed, such as Ubuntu's network monitor, which stops with `buffer overflow detected`
- `--minimal` for small virtual machines, offered by itself when the disk is small, and `--uninstall`
- git is no longer needed by any tool

### Web version

- `argus-web start`, `stop`, `restart`, `status` and `logs`: it runs in the background, so the terminal can be closed
- `argus-web enable` starts it with the computer, `argus-web disable` turns that off
- `argus-web password` sets a new password

### Tools on older systems

- radare2, mobsfscan and apksigner in versions that start on Ubuntu 18.04 and 20.04 and Debian 11. Before, some failed or found nothing there

### Other

- A new picture at the start and a new logo
- [Getting started](docs/GETTING_STARTED.md), a guide for beginners: install, sudo, open the web version, after a restart, VirtualBox

## 1.0.2 (2026-12-26)

### Console

- `argus` opens a console in the style of Metasploit: set options, search and choose phases, run, read findings and extracted data
- Tab completion, history without API keys, command files, and a live line with the running phase and its time

### Web interface

- `argus-web` runs Argus in the browser on your own computer or server: upload an APK or IPA, see MD5, SHA-1, SHA-256 and package details at once, watch each phase, read and download the report
- App pages with findings, extracted data, permissions, components, the decoded manifest or Info.plist, a viewer with search for the decompiled files, and MobSF's results
- A Tools page with installed and latest versions, buttons to install and update, and MobSF at one click
- Encrypted with a self-signed certificate made on your own computer; one account; reachable from other computers only when you say so
- The installers ask for the command line, the web version or both, and `argus-cli` is a second name for `argus`
- Missing Python packages are installed into Argus's own environment, or explained
- A guide in [docs/WEB.md](docs/WEB.md) and a Help page

### Results

- A new HTML report with a summary, what to look at first, package details, extracted data and readable configuration files. It prints cleanly
- Extracted data in 15 categories: passwords, PIN codes, private and encryption keys, API keys, tokens, certificate pins, names, mail addresses, phone numbers, domains, IP addresses, URLs and more
- Each key is identified: provider, service, how sure that is, and why it matters. Google keys are told apart by their name and the code around them
- Problems and secrets reported by several tools are one entry that names all of them
- OWASP Mobile Top 10 (2024) labels next to MASVS and CWE
- MD5, SHA-1, SHA-256, permissions, components, signature and certificate, without any other tool

### New checks

- A Protections table for Android and iOS, with present, missing or unknown for each: certificate pinning, screenshots, root or jailbreak detection, overlays, ASLR, stack canaries, ARC, encryption, symbols, backups and debugging
- Measures how much of the app's own code ProGuard or R8 renamed
- Retire.js finds JavaScript libraries with known vulnerabilities in hybrid apps, once installed with `argus install retire`. Scanning with it needs no internet access
- Titles that say what is missing, such as "Screenshots are not blocked"

### Tools

- Argus looks for new releases of itself, MobSF and every tool at each start and asks before updating; `argus update` does it on demand
- `argus doctor` finds broken Python, Java, Docker and tool installations, and `--fix` repairs tools
- If Apktool, JADX or MobSF fails, other ways are tried within the same time limit, and the report lists each try
- The installers pick a Python that is new enough, wait for other package managers, retry downloads, and carry on when one package is missing
- Ubuntu 22.04 ships a Node.js that is too old for RMS, bagbak and Retire.js, so a newer one is installed beside it for them
- A tool that does not support the system's Python is installed with another one if there is one

## 0.1.0 (2026-12-26)

### Phase engine and built-in checks

- Phase manager with a time limit on every phase, a SIGALRM backstop, isolation and a reason for every phase that did not run
- Built-in misconfiguration check and secret scanner, plus signing and technology checks
- Guided wizard, config file, resume, version check
- Markdown, HTML, JSON and SARIF reports

### Static tools

- Apktool, JADX, apksigner, APKiD, radare2, Quark-Engine, mobsfscan, TruffleHog, ohmyg0sh, APKHunt, AndroBugs and StaCoAn
- `argus install` fetches the latest release of each tool into its own folder and records the version

### MobSF

- Static analysis of APKs and IPAs through the MobSF REST API
- `argus mobsf start` runs a private server that has no internet access

### Reputation services

- VirusTotal, Koodous, Pithus and OSV, each only with `--online` and, where one is needed, an API key
- The file itself is uploaded only with `--allow-upload` as well

### Device phases

- Install, Frida, mitmproxy, objection, Drozer, device storage and RMS, only on a confirmed rooted device or emulator
- Argus's own Frida scripts: runtime observation, certificate pinning bypass, root hiding, and a Flutter bypass that finds the check by itself
- `argus device setup` puts a matching Frida server on the device; `argus patch` makes and signs a test copy of an APK

### Advanced phases

- Ghidra, Mariana Trench, Appshark, IDA Pro and AppSweep, each off until enabled
- `external_tools` in the settings file adds a tool without code

### iOS

- Static: ipsw (class-dump and entitlements), rcodesign, radare2, TruffleHog, Ghidra and MobSF, all on Linux
- On a jailbroken device over USB: Frida with a pinning bypass, objection, RMS and bagbak

### Installers and documentation

- `install-kali.sh`, `install-ubuntu.sh` and `install-parrot.sh`, tested from a clean system on Kali, Ubuntu 22.04, Ubuntu 24.04 and Parrot
- Works around objection 1.12.5 not starting on Python 3.10, and installs the Pango library APKHunt needs
- mobsfscan no longer reads bundled libraries, which made it slow
- Tests that run the real tools on sample apps, a record of what was tested, guides, a demo and a sample report
