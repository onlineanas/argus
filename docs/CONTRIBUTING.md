# Contributing

Bug reports, fixes and new tools are welcome. For a new tool, open an issue first with a link to the project.

```bash
git clone https://github.com/onlineanas/argus.git && cd argus
python3 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest            # no security tools, device or network needed
ruff check .
```

With the real tools installed (`argus install`), run them on sample apps:

```bash
ARGUS_SAMPLE_APK=InsecureBankv2.apk ARGUS_SAMPLE_IPA=UnCrackable-L1.ipa pytest -m slow
```

[InsecureBankv2](https://github.com/dineshshetty/Android-InsecureBankv2) and the
[OWASP UnCrackable apps](https://github.com/OWASP/mastg/tree/master/Crackmes) are good samples. Do not commit apps.

## What a pull request needs

- **A tool that exists.** Link its repository and say which version you ran it with. No placeholders.
- **A test** built on output recorded from the real tool, including one case where the tool fails.
- **The license** in the class and in [TOOL_MATRIX.md](TOOL_MATRIX.md). Do not copy GPL or AGPL code into this repository,
  because that would change the license of the whole project.
- **No commercial software** bundled or downloaded.
- **Nothing sent anywhere** without `--online`, and no file uploaded without `--allow-upload`.
- An honest "Verified" entry. "Not tested on a real device" is a fine thing to write.

[ARCHITECTURE.md](ARCHITECTURE.md#adding-a-tool) shows how a tool is added.

## Reporting a security problem

If you find a vulnerability in Argus itself, use "Report a vulnerability" on the repository's Security tab rather than a
public issue. Never attach a client's app or a report with real secrets to an issue.
