# When something does not work

Installing for the first time? [Getting started](GETTING_STARTED.md) explains each step and its usual problems.

Start with this. It checks Python, Java, Docker, the network, disk space and whether every tool really starts:

```bash
argus doctor          # says what is wrong and how to fix it
argus doctor --fix    # also installs broken tools again
```

One broken tool never stops a scan. Its phase is skipped or marked as failed, the report says why, and the rest runs.

## Installing

| You see | Do this |
|---|---|
| `argus: command not found` or `argus-web: command not found` | Open a new terminal. Still not? Run `git pull` and `bash install.sh`, as the user who wants to use it |
| `*** buffer overflow detected ***`, or another program called `argus` starts | Ubuntu, Debian and Kali have a network monitor with that name. Use `argus-cli`, or `sudo apt remove argus-client argus-server` |
| Your Python is too old or missing | Nothing. `bash install.sh` gives Argus its own and leaves the system's alone |
| `ensurepip is not available` | `bash install.sh`, or `sudo apt install python3-venv` |
| `cannot execute binary file`, or a `GLIBC_…` version `not found` | The tool is too new for your system. `argus-cli install NAME` picks one that fits, where there is one |
| `externally-managed-environment` | You ran `pip` yourself. Use the installer or `argus install`; they never touch the system's Python |
| Could not get the apt lock | Another program is installing updates. The installer waits five minutes; run it again after that |
| `These system packages could not be installed` | The rest was installed. Run `sudo apt update`, then `bash install.sh` again |
| `certificate verify failed` | Your company's proxy replaces certificates. Set `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` to its certificate file |
| `No matching distribution found` | That tool has no release for your Python. `argus install` tries your other Python versions by itself |
| `Failed building wheel` | `sudo apt install build-essential python3-dev libffi-dev`, then `argus install NAME` |

## Scanning

| You see | Do this |
|---|---|
| `is not installed; install it with …` | Run that command. The scan works without the tool too |
| `TIMEOUT` | Give the phase more time: `--phase-timeout jadx=1800`, or `set PHASE_TIMEOUT jadx=1800` |
| `UnsupportedClassVersionError` | Java is too old: `sudo apt install default-jre-headless` |
| `OutOfMemoryError` from JADX | It is tried again with fewer threads by itself. If that fails too, close other programs |
| `this is a bundle of split APKs` | Unzip the XAPK or APKS file and scan `base.apk` |
| Few results for an App Store IPA | It is encrypted. Copy a decrypted one from a jailbroken iPhone; see [DEVICE.md](DEVICE.md) |
| A phase `FAILED` | Look in `logs/` inside the results folder for the tool's own output |

## MobSF and Docker

| You see | Do this |
|---|---|
| `no MobSF server answers` | `argus mobsf start` |
| MobSF asks for a user name and password | Not needed: the results are in the app's MobSF tab in the web version, and in the report |
| `Cannot connect to the Docker daemon` | `sudo systemctl start docker` |
| `permission denied` with `docker.sock` | `sudo usermod -aG docker $USER`, then log out and in |
| `no API key configured for mobsf` | `argus mobsf start` saves one. For your own server, set `ARGUS_MOBSF_API_KEY` |

## Updates

| You see | Do this |
|---|---|
| Argus asks about updates each time | It asks once for each set of new releases. Turn it off with `updates: never` in the settings, or `set UPDATES never` and `save` |
| `latest: unknown` | GitHub, PyPI or npm could not be reached. Scans work without them |
| A tool broke after an update | `argus doctor --fix`, or `argus install NAME` |

## Still stuck

[Open an issue](https://github.com/onlineanas/argus/issues) with the output of `argus doctor` and `argus versions`. Leave the
app, its name and the report out if they are confidential.
