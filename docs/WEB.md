# The web version

Argus in a browser, running on your own computer or server. You upload an APK or IPA, see its hashes and package details at
once, start a scan, watch each phase, and read or download the report. It uses the same engine, tools, keys and settings as
the command line, so you can install one or both.

![An app after a scan](screenshots/web-overview.png)

- [Install](#install) · [Start](#start) · [First scan](#first-scan) · [The pages](#the-pages) · [MobSF](#mobsf)
- [Use it from other computers](#use-it-from-other-computers) · [Certificate](#the-certificate) · [Start with the computer](#start-it-with-the-computer)
- [Updates](#updates) · [Security](#security) · [Problems](#problems) · [All options](#all-options)

## Install

```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/onlineanas/argus.git && cd argus
bash install.sh
```

This installs the web version, the command line and the tools, and offers to start the web version at the end. Every step is explained
in [Getting started](GETTING_STARTED.md). For MobSF, add `--docker`.

**Without the script**, for example in your own Python 3.10 or newer environment:

```bash
python3 -m venv ~/argus-env
~/argus-env/bin/pip install 'argus-mobile[web] @ git+https://github.com/onlineanas/argus.git'
~/argus-env/bin/argus install      # the tools
~/argus-env/bin/argus-web
```

## Start

```bash
argus-web start
```

```
[+] The web version is running. Open this in your browser:

        https://localhost:8765

    or this link, which signs you in once without the password:

        https://localhost:8765/signin/…

    Password:  K3Uiq1qkXngkhC5D
    Note it now; it is not shown again.
```

1. **Note the password.** It is made up on the first start and not shown again. Change it under Settings, or with
   `argus-web password`.
2. **Open the address**, or the link, which signs you in once without the password.
3. **Accept the certificate.** Argus made it on your computer, so the browser does not know it and warns the first time. See
   [below](#the-certificate).

It runs in the background until you stop it or the computer restarts. No sudo is needed.

| Command | Effect |
|---|---|
| `argus-web start`, `stop`, `restart` | Start in the background, stop, or both. A scan that was running is kept, and you can resume it |
| `argus-web status` | Whether it runs, at which address, and whether it starts with the computer |
| `argus-web enable`, `disable` | [Start it with the computer](#start-it-with-the-computer), or no longer |
| `argus-web password` | Set a new password |
| `argus-web logs` | Its last output |
| `argus-web` | Run it in this terminal and open the browser. Ctrl+C stops it |

[Options](#all-options) go after the command: `argus-web start --port 9000`.

## First scan

1. Drop an APK or IPA on the **Scans** page. The app's page opens with MD5, SHA-1 and SHA-256, name, package, version, minimum
   Android or iOS version, permissions, components and the signing certificate. Nothing has been scanned yet.
2. Look through the phases. What is installed is switched on, except the slow advanced ones. A line in each group names what is
   missing and why.
3. Confirm that you are authorized to test the app, and select **Start scan**.
4. Watch the phases. A phase that fails or runs out of time is skipped with its reason, and the scan goes on.

![A scan in progress](screenshots/web-progress.png)

Several scans wait for each other. `--jobs 2` runs two at a time, if the computer has the memory for it.

## The pages

| Page or tab | What it shows |
|---|---|
| **Scans** | Every uploaded app with its findings and status |
| **Overview** | What to look at first, which protections the app has or lacks, hashes, package details, certificate, and what the app is built with |
| **Findings** | One entry per problem, worst first, with what each tool said. Filter by severity, tool, text, or only the interesting ones |
| **Extracted data** | Keys with what each one is and why it matters, passwords, PINs, domains, IP addresses, names, emails and phone numbers. Secrets are shortened unless the scan was started with "Show secrets in full" |
| **Permissions**, **Components** | What the app may do, and which parts other apps can start |
| **Manifest** or **Info.plist** | The decoded file, with the app's network rules, texts or entitlements below it |
| **Files** | The decompiled source and unpacked files, with a search through names and contents |
| **MobSF** | MobSF's own report: score, its ratings for certificate, network, manifest, code and libraries, possible secrets, trackers, domains and addresses. If MobSF did not run, the reason and what to do |
| **Phases** | What ran, how long it took, which version, and why something did not |
| **Reports** | HTML, Markdown, JSON and SARIF, and the tools' raw output as a zip |
| **Tools** | Installed and latest version of every tool, with buttons to install, update, and start MobSF |
| **Settings** | API keys, MobSF address, update behaviour, password |
| **Help** | A short version of this guide |

![Findings](screenshots/web-findings.png)

![Protections of an iOS practice app](screenshots/web-protections.png)

![Keys, passwords and addresses taken from a test app](screenshots/web-data.png)

## MobSF

Under **Tools**, select **Start MobSF**. Argus downloads it the first time (about 800 MB), starts it in Docker, creates its key and
connects to it. Wait until the page says **Ready for scans**. From then on every scan includes MobSF, its findings appear with the
others, and its whole report is in the app's **MobSF** tab. Apps you scanned earlier need **Scan again**.

**You need no MobSF account and never sign in to it.** Argus talks to MobSF with the key it created. The sign-in page appears only if
you open MobSF's own address, which you do not need. The results stay in Argus after MobSF is stopped.

MobSF leaves out code it takes for a system library, such as packages that start with `com.android.`. The tab says so when that
happens to the app itself.

This needs Docker, which `./install-….sh --docker` installs, and a user who may use it: `sudo usermod -aG docker $USER`, then sign
out and in. The private server has no internet access, so it cannot tell anyone which app you test.

To use a MobSF server you already have, enter its address and API key under **Settings**. If it is on another computer, scans use it
only with "Allow outside services" on, because the app is sent there.

## Use it from other computers

By default only the computer that runs Argus can open the page. To open it to your network:

```bash
argus-web stop
argus-web start --host 0.0.0.0
```

The terminal lists the addresses, for example `https://192.168.1.20:8765`. If you use a name, say so, because Argus refuses names it
does not know:

```bash
argus-web start --host 0.0.0.0 --allow-host argus.lan
```

Open the port if you have a firewall: `sudo ufw allow from 192.168.1.0/24 to any port 8765 proto tcp`.

For a virtual machine, see [VirtualBox](GETTING_STARTED.md#virtualbox-and-other-virtual-machines).

**Without opening a port**, use an SSH tunnel. Type `argus-web start` on the server, then on your own computer:

```bash
ssh -L 8765:localhost:8765 you@server      # and open https://localhost:8765
```

## The certificate

The connection is always encrypted. At the first start, Argus makes a self-signed certificate and key in its data folder. They are
different on every computer, never leave yours, and are not part of this repository. The certificate covers `localhost`, the
computer's name and its addresses, and is renewed before it runs out or when a new name is added.

Because no outside company vouches for it, the browser warns once. Compare the SHA-256 fingerprint in the browser with the one in the
terminal, then continue. To avoid the warning, import `~/.local/share/argus/web/argus-web.crt` into the browser or system as a
trusted certificate.

| To | Use |
|---|---|
| Use your own certificate | `--cert fullchain.pem --key privkey.pem` |
| Make a new self-signed one | `--new-cert` |
| Leave encryption to nginx, Caddy or another proxy on the same computer | `--http --allow-host argus.example.org` |

A proxy must pass the original `Host` header on and accept large uploads. For nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8765;
    proxy_set_header Host $host;
    client_max_body_size 1g;
    proxy_request_buffering off;
}
```

## Start it with the computer

```bash
argus-web enable                    # add options if you use any: argus-web enable --host 0.0.0.0
argus-web disable                   # no longer
```

It asks for your sudo password, because it adds a system service, `/etc/systemd/system/argus-web.service`. The server itself still runs
as your normal user. `argus-web stop`, `start`, `status` and `logs` keep working.

## Updates

Argus compares your tools, MobSF and itself with their latest releases at every start and once a day after that. The Tools page
marks what is outdated, and its button updates it. Under Settings you can have updates installed by themselves, or switch the check
off. `--no-update-check` does the latter for one server. Only the names of the tools are looked up.

After an update of Argus itself, or of MobSF, restart it to use the new version.

## Security

Whoever signs in can upload files and start tools on the server, so treat the password like one for the computer itself.

- The server listens on this computer only, unless you use `--host`. **Do not put it on the public internet.**
- One account. The password is stored as a salted hash, wrong attempts are limited, and a new password signs everyone out.
- Uploaded names are never used as paths. Everything from an app is shown as text. Reports open in a sandbox.
- Requests from other sites and for unknown host names are refused.
- Nothing about an app is sent out unless you allow outside services for that scan.
- Uploads, results and keys are readable only by the user who runs Argus. They stay until you delete the scan.
- Run it as a normal user, not as root. The tools it starts open files you may not trust.

## Problems

| What you see | What to do |
|---|---|
| `needs packages that are not usable yet` | Argus installs them into its own environment. If it cannot, it prints the reason and the command to run |
| `this Python belongs to the system` | Run `bash install.sh`. Argus does not change the system's Python |
| `cannot listen on …: Address already in use` | Another program has the port. Choose another: `argus-web start --port 9000` |
| `already running with this data folder` | `argus-web status` shows its address, `argus-web stop` stops it |
| `argus-web: command not found` | Run `bash install.sh` again, with the newest version (`git pull`) |
| It is gone after a restart | `argus-web start`, or `argus-web enable` once |
| `This server does not answer to the name …` | Add `--allow-host` and that name |
| The browser says the site sent an invalid response | Use `https://`, not `http://` |
| Forgotten password | `argus-web password`, then `argus-web start`. Scans are kept |
| The file is larger than this server accepts | `--max-upload 3000`, in MB |
| Docker is not usable | See [MobSF](#mobsf) |
| A tool is missing or broken | `argus doctor` says what is wrong, and `argus doctor --fix` repairs what it can |

## All options

| Option | Effect |
|---|---|
| `--host ADDRESS`, `--port N` | Where to listen. Default `127.0.0.1` and `8765` |
| `--allow-host NAME` | Also answer to this name. Can be repeated |
| `--cert FILE`, `--key FILE`, `--new-cert`, `--http` | [Certificate](#the-certificate) |
| `--max-upload MB` | Largest file. Default 1024 |
| `--jobs N` | Scans at the same time. Default 1 |
| `--no-update-check`, `--no-browser` | Do not look for updates, do not open a browser |
| `--set-password` | Choose a new password and exit |

Uploads and results are in `~/.local/share/argus/web`. Set `ARGUS_WEB_HOME` to keep them elsewhere. `argus web` is the same as
`argus-web`.
