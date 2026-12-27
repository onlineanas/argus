# Getting started on a new computer

For everyone who has not used Argus, or Linux, much. It goes from an empty system to a first report. Copy the commands into a
terminal one at a time and press Enter after each.

- [What you need](#what-you-need) · [Install](#install) · [Do I need sudo?](#do-i-need-sudo)
- [Open the web version](#open-the-web-version) · [Use the terminal](#use-the-terminal) · [After a restart](#after-a-restart)
- [VirtualBox](#virtualbox-and-other-virtual-machines) · [When a step fails](#when-a-step-fails) · [Update](#update) · [Remove](#remove)

## What you need

| | At least | Better |
|---|---|---|
| System, 64-bit | Ubuntu 18.04 to 24.04, Debian 11 or 12, Kali, Parrot | Ubuntu 24.04, Debian 12 or a current Kali |
| Memory | 2 GB | 4 GB, or 8 GB with MobSF |
| Free disk space | 5 GB | 15 GB |
| Internet | For installing and updating | |

You do **not** need to install Python, Java or anything else first. The installer looks at what is there, lists what is missing or
too old, asks you, and then installs it.

## Install

```bash
sudo apt update
sudo apt install -y git
git clone https://github.com/onlineanas/argus.git
cd argus
bash install.sh
```

The same command works on every system. It takes 2 to 5 minutes, longer in a slow virtual machine, and goes like this:

1. **Checks this computer:** system, disk space, memory, Python, Java. What is missing is marked `[need]`, with the reason.
2. **Asks before it installs system packages.** Press Enter for yes.
3. **Installs Argus.** It needs Python 3.10 or newer. If yours is older or missing, Argus gets its own copy. Your system's Python is
   not changed, because other programs need it.
4. **Adds the commands** `argus`, `argus-cli` and `argus-web`, which work in every terminal right away.
5. **Installs the security tools**, tests everything, and offers to start the web version.

You can run it again at any time. It keeps what is there and only adds what is missing.

Is the computer small or the internet slow? `bash install.sh --minimal` installs only Argus and its own checks, in about a minute.
You can add the tools later by running `bash install.sh`. All options: `bash install.sh --help`.

## Do I need sudo?

| For | sudo? |
|---|---|
| Installing | Yes, but do not type it yourself. Run `bash install.sh`; it asks for your password when it needs it |
| Scanning, `argus`, `argus-web start` and `stop` | No. A normal user is safer, because the tools open files you may not trust |
| Starting the web version with the computer, `argus-web enable` | Yes, it asks by itself |

Your user has no sudo rights, which is common on Debian? Type `su -` and the root password, go to the folder with
`cd /home/YOUR-NAME/argus`, and run `bash install.sh` there. Working as root all the time also works, but is not recommended.
Argus belongs to the user who installed it. Use that same user to start it.

## Open the web version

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

1. Open the address in the browser **of the same computer**. Type the `https://` too.
2. The browser warns about the certificate, because Argus made it itself on your computer. Choose **Advanced**, then **Accept the
   Risk and Continue** (Firefox) or **Proceed to localhost** (Chrome).
3. Sign in with the password from the terminal. Lost it? `argus-web password` sets a new one.
4. Drop an APK or IPA on the page, confirm that you may test the app, and select **Start scan**.

It runs in the background, so you can close the terminal.

| To | Type |
|---|---|
| See whether it runs, and where | `argus-web status` |
| Stop it | `argus-web stop` |
| Start it again | `argus-web start` |
| See what it printed | `argus-web logs` |
| Use another port | `argus-web start --port 9000` |

More in the [guide to the web version](WEB.md).

## Use the terminal

```bash
argus-cli
```

```
argus > set TARGET /home/you/Downloads/app.apk
argus > run
argus > findings high
argus > loot
argus > exit
```

`help` lists all commands. To scan with one line instead: `argus-cli scan app.apk`. The report is `report.html` in the folder
that is shown at the end; open it in a browser. Next: [the console](CONSOLE.md) and [reading the results](RESULTS.md).

No app at hand? [InsecureBankv2](https://github.com/dineshshetty/Android-InsecureBankv2) is an Android app made for practice.

## After a restart

`argus` and `argus-cli` work right away. The web version is off after a restart. Start it by hand:

```bash
argus-web start
```

or let it start with the computer from now on. You need to do this once:

```bash
argus-web enable       # turn it off again with: argus-web disable
```

Your scans, password and settings are kept in both cases.

## VirtualBox and other virtual machines

Settings that work well: **4 GB** memory (2 GB is enough for small apps), **2** processors, a **25 GB** disk, and Network
**Attached to: NAT**.

**To open the page in the browser inside the virtual machine**, nothing more is needed: `argus-web start`.

**To open it in the browser of your own computer**, outside the virtual machine:

1. In the virtual machine: `argus-web stop`, then `argus-web start --host 0.0.0.0`
2. In VirtualBox: the machine's **Settings > Network > Advanced > Port Forwarding**. Add a rule with Host IP `127.0.0.1`,
   Host Port `8765` and Guest Port `8765`. Leave Guest IP empty.
3. On your own computer, open `https://localhost:8765`.

With **Attached to: Bridged Adapter** instead of NAT there is no rule to add. Open the address with numbers that
`argus-web start --host 0.0.0.0` shows, such as `https://192.168.1.20:8765`. Everyone in your network can then reach the
sign-in page.

To keep this after a restart: `argus-web enable --host 0.0.0.0`.

**Little memory?** Close the browser while a scan runs, or add swap space:

```bash
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
```

## When a step fails

The installer repairs common problems by itself, such as half-installed packages or a wrong clock, and tries again. If that does not help, it shows the last lines of the error, says what to do in plain words, and
waits. Fix it in a second terminal, then press **Enter** to try again. **s** goes on without that part, **q** stops. After stopping,
run `bash install.sh` again; it continues where it was.

| You see | Do this |
|---|---|
| The internet does not answer | `ping -c 2 github.com`. In VirtualBox: Settings > Network > NAT, and tick **Cable connected** |
| Another program is installing updates | New systems do this for some minutes after the first start. Wait, then press Enter |
| The clock is wrong | Common after a virtual machine was paused: `sudo timedatectl set-ntp true` |
| The disk is full | `sudo apt clean`, or give the virtual machine a larger disk |
| Packages do not fit together | `sudo apt --fix-broken install && sudo apt full-upgrade` |
| `argus: command not found` | Open a new terminal. Still not? `bash install.sh` again, as the user who wants to use it |
| `*** buffer overflow detected ***`, or another program starts | Ubuntu, Debian and Kali have a network monitor that is also called `argus`. Use **`argus-cli`**, or remove the other one: `sudo apt remove argus-client argus-server` |
| `argus-web: command not found` | It was installed by an older version. Get the new one: `git pull`, then `bash install.sh` |
| The browser cannot open the page | `argus-web status`. Use `https://`, not `http://` |
| A tool is marked as failed | `argus-cli doctor --fix`. Scans work without it; only its phase is left out |

Everything the installer did is in `~/.local/share/argus/install.log`. More in
[When something does not work](TROUBLESHOOTING.md). Still stuck?
[Open an issue](https://github.com/onlineanas/argus/issues) with the last 30 lines of that file and your system's version.

## Update

```bash
cd argus
git pull
bash install.sh
```

`argus-cli update` brings the tools to their latest versions. Argus also tells you when there are new ones.

## Remove

```bash
cd argus
bash install.sh --uninstall
```

It asks before it deletes scans made in the web version. System packages such as Java stay.
