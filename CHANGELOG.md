# Changelog

## Unreleased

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
