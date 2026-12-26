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
git clone https://github.com/onlineanas/argus.git && cd argus
./install-kali.sh        # or ./install-ubuntu.sh, or ./install-parrot.sh
```

The script asks how you want to use Argus:

```
  1) Command line     guided scans and a console in the terminal
  2) Web              a page in your browser, on this or another computer
  3) Both
```

To answer in advance, for example in a script, add `--cli`, `--web` or `--both`. Without a terminal to ask in, the command line
version is installed. Run the script again to change your mind; tools, settings and scans are kept.

| You chose | Commands |
|---|---|
| Command line | `argus-cli`, or `argus` for short |
| Web | `argus-web` |
| Both | Both of them |

`argus` is there in every case, because it also installs and updates the tools. The other install options, such as `--docker` for
MobSF, are in the [README](../README.md#install).

**Without the script**, for example in your own Python 3.10 or newer environment:

```bash
python3 -m venv ~/argus-env
~/argus-env/bin/pip install 'argus-mobile[web] @ git+https://github.com/onlineanas/argus.git'
~/argus-env/bin/argus install      # the tools
~/argus-env/bin/argus-web
```

## Start

```bash
argus-web
```

```
Argus web 1.0.2
    https://localhost:8765

[+] First start. Your password is  K3Uiq1qkXngkhC5D
```

1. **Note the password.** It is made up on the first start and not shown again. Change it under Settings, or with
   `argus-web --set-password`.
2. **Open the address.** On a desktop the browser opens by itself. The terminal also shows a link that signs you in once without
   the password.
3. **Accept the certificate.** Argus made it on your computer, so the browser does not know it and warns the first time. See
   [below](#the-certificate).

Ctrl+C stops the server. A scan that was running is kept, and you can resume it.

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
| **MobSF** | MobSF's score, trackers, domains and addresses |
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
connects to it. Later scans include it, its findings appear with the others, and the app's page gets a MobSF tab.

This needs Docker, which `./install-….sh --docker` installs, and a user who may use it: `sudo usermod -aG docker $USER`, then sign
out and in. The private server has no internet access, so it cannot tell anyone which app you test.

To use a MobSF server you already have, enter its address and API key under **Settings**. If it is on another computer, scans use it
only with "Allow outside services" on, because the app is sent there.

## Use it from other computers

By default only the computer that runs Argus can open the page. To open it to your network:

```bash
argus-web --host 0.0.0.0
```

The terminal lists the addresses, for example `https://192.168.1.20:8765`. If you use a name, say so, because Argus refuses names it
does not know:

```bash
argus-web --host 0.0.0.0 --allow-host argus.lan
```

Open the port if you have a firewall: `sudo ufw allow from 192.168.1.0/24 to any port 8765 proto tcp`.

**Without opening a port**, use an SSH tunnel. Start plain `argus-web` on the server, then on your own computer:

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

Start `argus-web` once by hand to get the password. Then save this as `~/.config/systemd/user/argus-web.service`:

```ini
[Unit]
Description=Argus web

[Service]
ExecStart=%h/.local/bin/argus-web --no-browser
Restart=on-failure
TimeoutStopSec=60

[Install]
WantedBy=default.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now argus-web
sudo loginctl enable-linger $USER          # also run while you are not signed in
journalctl --user -u argus-web             # its output
```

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
| `this Python belongs to the system` | Run the install script again with `--web`. Argus does not change the system's Python |
| `cannot listen on …: Address already in use` | Another program has the port. Choose another: `argus-web --port 9000` |
| `already running with this data folder` | Open the page that is running, or stop it first |
| `This server does not answer to the name …` | Add `--allow-host` and that name |
| The browser says the site sent an invalid response | Use `https://`, not `http://` |
| Forgotten password | Stop the server, run `argus-web --set-password`, start it again. Scans are kept |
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
