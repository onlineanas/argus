# How Argus works

```
wizard.py / cli.py  ->  RunConfig  ->  manager.py  ->  tools/*  ->  report.py
   questions            choices        runs phases     one each      four formats
```

| File | Job |
|---|---|
| `cli.py`, `wizard.py`, `ui.py` | Options and questions. Nothing else asks the user anything |
| `model.py` | `RunConfig`, `Target`, `Finding`, `PhaseResult` and the fixed status values |
| `archive.py`, `axml.py` | Check and open APK and IPA files safely; read Android's binary XML |
| `manager.py` | Order, skipping, time limits, isolation, saving state. The only place that decides whether a phase runs |
| `proc.py` | Starts programs without a shell, and kills the whole process group on timeout |
| `checks/` | The built-in checks. Python only |
| `tools/` | One class per tool |
| `data/` | Frida scripts, the mitmproxy add-on, and drivers that run inside a tool's own environment |
| `redact.py`, `report.py` | Remove secrets, then write Markdown, HTML, JSON and SARIF |
| `installer.py`, `versions.py` | Fetch the latest release of each tool; compare versions |
| `devices.py`, `device_setup.py`, `patch.py`, `mobsf_server.py` | Device check, Frida server, patched APKs, private MobSF |
| `appinfo.py`, `resources.py` | Package details, certificate and icon, read straight from the APK or IPA |
| `web/` | The [web version](WEB.md): server, scan queue, sign-in, certificate, and the page in `web/static` |

## The web version

A small Flask application behind the cheroot server, with a JSON API and one page in plain JavaScript. There is no build step and
nothing is loaded from other sites. Both packages, and `cryptography`, are in the `web` extra, so the command line version does not
need them.

- **A scan is a separate process**, `web/worker.py`, that uses the same `PhaseManager` as the command line. Time limits work the
  same way, a crash cannot stop the server, and stopping a scan is a signal.
- **Each scan is a folder**: the app, `meta.json` written only by the server, and `run/` written only by the worker. A server that
  was stopped picks up from there.
- **Consent is repeated on the server.** A start request without the authorization confirmation is refused, and outside services,
  uploading and devices are off unless that request switches them on.
- **The page never builds HTML from data.** Everything from an app is inserted as text, and the content security policy forbids
  inline scripts. The report is served in a sandbox.

## Rules

- **One phase is one tool.** A crash, a bad exit code or an exception becomes that phase's `FAILED` and nothing else.
- **Two time limits.** Every program gets a limit. The manager also sets a `SIGALRM` a few seconds later, for code that
  ignores the first.
- **No silent skips.** Every phase is in the report once, and one that did not succeed has a reason and a `code`.
- **Consent is checked centrally.** The manager refuses network, device and advanced phases before the tool's code runs.
- **Tool output is untrusted.** The app controls much of it. It is escaped in reports, archives are unpacked inside their
  own folder with size limits, and XML entities are refused.
- **Keys stay out of sight.** They are passed through the environment or a header, not on the command line, and removed
  from error messages.

## Adding a tool

If it is a command line program, the `external_tools` setting may be enough; see [USAGE.md](USAGE.md#settings-and-api-keys).
Otherwise write a class and add it to the list in its module. The engine, wizard and reports need no change.

```python
class MyTool(Tool):
    id = "mytool"
    name = "My tool"
    platforms = ("android",)
    license = "MIT"
    url = "https://example.org/mytool"
    summary = "What it looks for, in one line"
    timeout = 300
    binaries = ("mytool",)
    latest = "github:owner/mytool"

    def run(self, target, config, timeout):
        text = proc.run([self.binary(), str(target.path)], timeout, log(config, self))
        return self.result(findings=[...])
```

Set `network = True` if it contacts anyone, `kind = "dynamic"` if it needs a device, and `opt_in = True` if it is slow or
needs a license. Raise `PhaseSkipped` when there is nothing to do and `ToolError` when the output is unusable. A tool that
fails must never look like a clean result.

## Decisions

The original request contained two specifications. Where they disagree, this is what Argus does:

| Question | Decision |
|---|---|
| Static only, or also dynamic | Both. Dynamic phases need a confirmed device |
| Status names | `SUCCESS`, `FAILED`, `TIMEOUT`, `SKIPPED`, `DISABLED`, plus a `code` with the finer reason |
| State | One JSON file per run, replaced in one step. A database adds nothing here |
| Phase names | Tool names such as `jadx`, because that is what people type after `--skip` |
| Default network use | None |
| Quark-Engine's results | Information only. They describe behaviour, not vulnerabilities |
| Issues in bundled libraries | Ranked as information, and mobsfscan does not read those folders. That cut its run from about 30 to 8 seconds on the sample app, and to under 20 on a busy machine where it used to hit its time limit |
| MASVS group for debuggable apps | `MASVS-RESILIENCE-2` |
