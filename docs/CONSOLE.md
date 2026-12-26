# The console

Run `argus` and you are in a console that works like `msfconsole`: set options, pick phases, type `run`, then read the
results without leaving it.

![The Argus console scanning an Android app](demo/argus-console.gif)

## Your first scan

```
argus > set TARGET ~/apps/shop.apk
argus > set AUTHORIZED yes
argus > check
argus > run
argus > findings high
argus > loot
argus > report
```

- `TARGET` is the APK or IPA. Press Tab to complete file names.
- `AUTHORIZED yes` is your word that you may test this app. Without it `run` asks, and stops if you say no.
- `check` opens the file and shows which phases will run and why others will not. It scans nothing.
- `run` shows one live line for the running phase, with its number, its time and its limit. A finished phase leaves a line
  behind. Ctrl+C stops the scan and keeps what is done.

Prefer questions to options? Type `wizard`, or start with `argus scan`.

## What the marks mean

| Mark | Meaning |
|---|---|
| `[*]` | Information, or a phase that was skipped |
| `[+]` | It worked |
| `[-]` | It failed, or your input was wrong |
| `[!]` | A warning, or a phase that ran out of time |
| `[?]` | A question for you |

## Commands

`help` lists them, and `help run` explains one. Short forms work when they are clear.

### Scanning

| Command | What it does |
|---|---|
| `set NAME value` | Change an option. `set VIRUSTOTAL_KEY` without a value lets you type the key unseen |
| `unset NAME` | Back to the default. `unset all` does it for every option |
| `get NAME`, `options` | Show one option, or all of them |
| `check` | Look at the target, the device and the phases without scanning |
| `run` | Scan. `run -r FOLDER` continues an interrupted scan |
| `wizard` | Answer questions step by step instead |
| `save` | Keep options, phase choices and keys for next time. `TARGET` and `AUTHORIZED` are never saved |

### Phases

| Command | What it does |
|---|---|
| `show phases` | All phases, numbered. `show advanced` lists the slow ones that are off by default |
| `search WORDS` | Find phases. Narrow it: `search platform:ios tier:static`, `search license:gpl` |
| `info jadx` | What a phase does, its license, version and needs |
| `use jadx`, `back` | Work with one phase. `run` then runs only that one and what it depends on |
| `enable ghidra`, `disable quark` | Switch phases on or off for the next runs |

### Results

| Command | What it does |
|---|---|
| `findings` | Results of the last run, worst first. Problems that several tools report are listed once |
| `findings high` | High and critical only |
| `findings mobsf` | What one tool reported |
| `findings 3` | Everything about number 3: meaning, place, evidence, fix, OWASP, MASVS and CWE |
| `loot` | Counts what was found in the app: passwords, keys, tokens, PIN codes, names, addresses |
| `loot api-key` | One category, with what each key is, how sure that is, and where it is used |
| `loot all staging` | Search all of it |
| `report` | Where the report files are |
| `load FOLDER` | Open an older run |

### Tools and devices

| Command | What it does |
|---|---|
| `update`, `update --check` | Look for new releases of MobSF, all tools and Argus, and install them if you agree |
| `install NAME` | Install a tool or a group: `core`, `docker`, `dynamic`, `advanced`, `all` |
| `versions` | Installed and latest versions |
| `doctor`, `doctor --fix` | Find broken dependencies, and repair broken tools |
| `mobsf start`, `mobsf stop` | Your private MobSF server |
| `device setup`, `device stop` | Prepare a rooted test device; see [DEVICE.md](DEVICE.md) |
| `patch FILE --gadget` | A signed test copy without certificate pinning |

## Options

| Option | Default | Meaning |
|---|---|---|
| `TARGET` | | The APK or IPA to test |
| `AUTHORIZED` | no | You confirm that you may test this app |
| `TYPE` | auto | `auto`, `apk`, `ipa`, or `file` to search any file for secrets |
| `DYNAMIC`, `DEVICE`, `DYNAMIC_SECONDS` | no, any, 60 | Device phases, which device, and how long to watch the app |
| `ONLINE`, `UPLOAD` | no, no | Allow outside services; let them have the file itself |
| `SKIP`, `ENABLE`, `ONLY` | | Phase names, separated by commas |
| `TIMEOUT`, `PHASE_TIMEOUT` | | Seconds for every phase, or for some: `jadx=1200,ghidra=3600` |
| `FORMATS` | all | `html`, `json`, `sarif`, `all` or `none`. Markdown is always written |
| `OUTPUT` | | Results folder. Empty makes a new one for each run |
| `FAIL_ON` | high | Lowest severity that counts as a failed check |
| `MIN_SDK` | 24 | Report Android apps that install below this level |
| `REDACT` | yes | Shorten secrets in reports |
| `UPDATES` | ask | What to do about new releases at the start: `ask`, `auto` or `never` |
| `MOBSF_URL` | this computer | Address of your MobSF server |

`show keys` lists the API keys. Keys are shown as `(set)`, never in full, and are left out of the command history.

## Replay commands

Put commands in a file, one on each line. Lines that start with `#` are ignored.

```
# nightly.rc
set TARGET build/app.apk
set AUTHORIZED yes
disable stacoan
run
findings high
exit
```

```bash
argus console -r nightly.rc
argus console -q -x "set TARGET app.apk; check; exit"   # the same from the command line
```

Inside the console, `resource nightly.rc` does it too. For build servers, `argus scan --non-interactive` is the better
choice, because its exit code says whether something was found; see [USAGE.md](USAGE.md#without-questions).
