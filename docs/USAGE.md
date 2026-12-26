# Using Argus

For Argus in the browser, see [WEB.md](WEB.md). `argus-cli` and `argus` are the same command.

## The guided scan

Run `argus`. It asks only what it cannot work out itself, and every question can be answered with Enter or skipped.

1. **APK, IPA or skip, and the file path.** The file is opened and checked first. A file that is not a real APK or IPA is
   refused with the reason, and nothing runs. `skip` writes a report without a target.
2. **Authorization.** Anything but yes ends the program without writing a file.
3. **Device.** Say yes only if a rooted Android device, an emulator or a jailbroken iPhone is connected. Argus checks it.
   Without a confirmed device, every device phase is skipped. See [DEVICE.md](DEVICE.md).
4. **Outside services.** No means nothing leaves your computer. Yes asks for each key you have not saved, and Enter skips
   that service.
5. **Phases.** A numbered list of what applies. Type numbers or names to switch phases on or off.
6. **Time limits.** Enter keeps the defaults, `600` sets all of them, and `ghidra=1800` sets one.
7. **Report formats.** Markdown is always written. HTML, JSON and SARIF are optional.

## Without questions

`argus scan FILE --authorized --non-interactive` never asks. `argus scan --help` lists every option. The most useful ones:

| Option | Effect |
|---|---|
| `--skip IDS`, `--only IDS`, `--enable IDS` | Choose phases. `argus phases` lists the names |
| `--timeout SEC`, `--phase-timeout ID=SEC` | Limit every phase, or one |
| `--dynamic`, `--device SERIAL` | Run the device phases |
| `--online`, `--allow-upload` | Allow outside services, and allow them to receive the file |
| `--resume DIR` | Continue an interrupted run without repeating finished phases |
| `--fail-on LEVEL` | Lowest severity that gives exit code 2, or `none` |
| `--type file` | Run only the secret scanner, on any file |
| `--no-redact` | Show secrets in full. The report then contains live credentials |
| `--save-config` | Remember these choices and keys |

**Exit codes**: 0, nothing at or above `--fail-on`. 2, something was found. 1, the scan could not start or the input was
wrong. 130, you pressed Ctrl+C; a partial report is written and can be resumed.

## Why a phase did not run

| Status | Meaning |
|---|---|
| `SUCCESS` | It finished. "No findings" is a result too |
| `FAILED` | The tool crashed or gave no usable output. Its log is in `logs/` |
| `TIMEOUT` | It used up its time. Raise it with `--phase-timeout` |
| `SKIPPED` | It could not or should not run here: wrong platform, not installed, no device, no key, offline |
| `DISABLED` | You turned it off |

The JSON report also has a fixed `code` for each reason, such as `SKIPPED_TOOL_MISSING`, for scripts to use.

## MobSF

```bash
argus mobsf start     # downloads MobSF, starts it, and saves its key in your settings
argus scan app.apk    # now includes MobSF
argus mobsf stop
```

The server listens on this computer only and has no internet access, because MobSF would otherwise look the app up in the
app stores and check every domain it finds. Add `--online` to allow that. To use a server you already have, set
`mobsf_url` in the settings and give its key as below.

## Settings and API keys

The settings file is `~/.config/argus/config.yaml`, readable only by you. Everything in it is optional:

```yaml
timeout: 900
phase_timeouts: {jadx: 1200}
disabled: [stacoan]
enabled: [ghidra]
offline: true
formats: [md, html, json]
min_sdk: 24                 # warn below this Android SDK level
api_keys:
  virustotal: "..."
options:
  dynamic_seconds: 120      # how long Frida and mitmproxy watch the app
  android_jar: /path/to/android.jar   # for Mariana Trench
external_tools:
  - id: mytool
    name: My tool
    command: [mytool, --out, "{output}", "{target}"]
    platforms: [android]
    timeout: 300
    findings:
      - {pattern: "VULNERABLE: .*", title: My tool found something, severity: high}
```

`{target}`, `{unpacked}`, `{sources}` and `{output}` are filled in by Argus. External tools are off until you pass
`--enable mytool`.

Keys can come from the environment instead, which wins over the file: `ARGUS_VIRUSTOTAL_API_KEY`, `ARGUS_KOODOUS_API_KEY`,
`ARGUS_PITHUS_API_KEY`, `ARGUS_MOBSF_API_KEY`, `ARGUS_APPSWEEP_API_KEY`.

## Keeping tools current

`argus versions` shows the installed and latest version of each tool. `argus install --update` updates those with a newer
release, and `argus install NAME` installs one. If the network is down the answer is "unknown" and scans carry on.

On Ubuntu 22.04 mitmproxy stays at 11.0.2, because newer versions need Python 3.12. It works.

## Results folder

```
argus-results/com.example.app-20261226-131430/
  report.md  report.html  report.json  report.sarif
  state.json     used by --resume
  logs/          what each tool printed
  artifacts/     decompiled source, raw tool output, captured traffic (not redacted)
```

## Cannot find the command

Debian and Kali have an unrelated network program that is also called `argus`. If you use it, start this one as
`argus-mobile`. Both names are installed in `~/.local/bin`, which must be on your `PATH`.
