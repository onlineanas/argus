# Reading the results

Each run makes a folder with `report.html`, `report.md`, `report.json` and `report.sarif`. The HTML report is one file. It
works without a network connection, follows your light or dark setting, and prints cleanly, so you can hand it over as a PDF.

[See a sample report](sample-report/report.md) for InsecureBankv2, a deliberately vulnerable app.

![The first page of the HTML report](screenshots/report-summary.png)

## What is in it

1. **Summary.** How many problems of each severity, and how they spread over the OWASP Mobile Top 10. Click a severity or a
   risk to filter the findings.
2. **Look at these first.** The most serious findings, and values such as a test server's address or a special user name.
3. **App details.** MD5, SHA-1 and SHA-256, version, supported systems, components, signature, certificate and permissions.
4. **Extracted data.** Everything the app gives away, sorted into categories.
5. **Findings.** Each with its meaning, place, evidence, fix and references.
6. **Configuration files.** `AndroidManifest.xml` or `Info.plist`, network settings and entitlements, readable.
7. **How this was tested.** Every phase with its result, time and version, what was tried when a tool failed, and why others
   did not run.

## One problem, one entry

Several tools often report the same thing. Argus knows about 29 common problems, such as a debuggable app or an exported
provider, by the names each tool gives them, and lists each once with all tools that saw it. The same secret found by
several tools is one entry too. Everything each tool said is still in `report.json` under `sources`, and in `artifacts/`.

## Extracted data

![Extracted data, sorted by category](screenshots/report-data.png)

| Category | Examples of what lands there |
|---|---|
| Passwords, PIN codes | Values stored as `password`, `dbPwd`, `pin`, or compared with one in the code |
| Private keys and key files | PEM keys, and `.p12`, `.jks`, `.bks`, `.p8` files inside the app |
| Encryption keys | Keys, salts and start values next to encryption code, and values that look like AES keys |
| API keys, tokens | Google, AWS, Azure, Stripe, Slack, GitHub, Firebase, Twilio and about 25 more, plus JSON Web Tokens |
| Addresses with credentials | `https://user:password@host` |
| Certificate pins | `sha256/…` pins |
| User names and personal names | Names the code compares with, and account names in build paths such as `/Users/jane/` |
| Email addresses, phone numbers | Mail addresses, `tel:` links and international numbers |
| Domains, URLs, IP addresses | With test systems, private addresses and cloud storage marked |
| Unidentified random strings | Long random text with no known format |

**What a key is.** Many keys show in their format who issued them. Google's do not: Maps, Firebase, YouTube and Gemini keys
look alike. Argus looks at the name a key is stored under and the code around it, says which service it is probably for and
marks how sure it is:

- **certain**: the format allows nothing else
- **likely**: the name says so, such as `google_maps_key`
- **best guess**: only the surroundings point to it

Argus never tries a key at its service. Doing that uses someone else's account, so confirm keys by hand, within what you
are allowed to test. Values that belong in an app, such as a Stripe publishable key, say so and are not marked for a first look.

Secrets are shortened to a few characters in every report. `--no-redact` shows them in full.

## OWASP Mobile Top 10 and MASVS

Findings carry a label from the [OWASP Mobile Top 10, 2024 edition](https://owasp.org/www-project-mobile-top-10/), next to the
[MASVS](https://mas.owasp.org/MASVS/) control and the CWE number. The label is a pointer for the reader, derived from the CWE
or MASVS group. It is not an assessment against the Top 10.

## Protections

The table lists what an app does to protect itself, and also what is fine, so that a check that passed can be told apart from one
that did not run.

| State | Meaning |
|---|---|
| Present | There are signs of it in the file. That does not show how well it works |
| Missing | The scan looked where it would be and found nothing. Unusual or hidden code can be overlooked, so confirm it on a device |
| Unknown | This scan could not tell: no Java source, an encrypted iOS program, or a library that may or may not be used for it |

**Obfuscated names** is measured: the share of the app's own classes with names such as `a` or `b0`, which ProGuard, R8 and similar
tools give. Known libraries are left out. From 25% on it counts as present.

## When a tool fails

| Phase | What is tried, in this order |
|---|---|
| Apktool | Full decode; keep damaged resources; without resources; without code; Argus's own manifest and resource reader |
| JADX | Normal; simple mode with fewer threads; fallback mode with one thread. If time runs out, finished files are kept |
| MobSF | Scan; upload and scan again from the start |

All tries share the phase's time limit. If none works, the phase is marked as failed, the scan moves on, and the report lists
each try. The package details and the readable manifest do not depend on any tool.

Without Java source from JADX, the extractor reads the text inside the compiled code instead. It then finds fewer names and
no line numbers.

## For scripts

`report.json` has everything. The most useful fields:

| Field | Content |
|---|---|
| `summary`, `owasp` | Counts by severity and by risk |
| `findings[]` | `title`, `severity`, `impact`, `location`, `evidence`, `recommendation`, `owasp`, `masvs`, `cwe`, `tools`, `interesting` |
| `categories[]`, `extracted[]` | `category`, `value`, `name`, `provider`, `service`, `confidence`, `why`, `locations`, `tools` |
| `protections[]` | `id`, `name`, `state` (`present`, `missing` or `unknown`), `detail` |
| `app` | Package details |
| `phases[]` | `status`, `code`, `reason`, `attempts`, `duration_s`, `version` |
| `files` | Paths of the manifest, decompiled source and raw tool output, relative to the folder |

`progress.json` in the same folder is replaced whenever a scan moves on: `done`, `total`, `percent` and the running phase.
`report.sarif` can be uploaded to GitHub code scanning and similar services.
