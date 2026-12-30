# What was tested

Checked on 26 and 27 December 2026. This page separates what was **really run** from what was only tested with stand-ins, so you
know which parts to trust and which to watch.

## Clean installs

Version 1.0.3 was installed with `bash install.sh` on an empty copy of each system. After it, each one ran the installer again, `argus doctor`,
a full scan of InsecureBankv2 (APK) and UnCrackable-L1 (IPA), and `argus-web start`, `status` and `stop` with a request to its page.

| System | Python there | Install | Second run | APK and IPA | Web version |
|---|---|---|---|---|---|
| Ubuntu 18.04 | None, Argus got its own | 2 min | 4 s | Every phase that applied finished | Answered |
| Ubuntu 20.04 | None, own | 2 min | 4 s | Same | Same |
| Ubuntu 22.04 | None, own | 2 min | 3 s | Same | Same |
| Ubuntu 24.04, as root, with Ubuntu's own `argus` program installed | 3.12, the system's | 2 min | 3 s | Same | Same |
| Debian 11, without git and with its security packages gone from the server | None, own | 2 min | 4 s | Same | Same |
| Debian 12 | None, own | 2 min | 3 s | Same | Same |
| Kali rolling | None, own | 2 min | 3 s | Same | Same |
| Parrot Security | None, own | 2 min | 3 s | Same | Same |

These were containers. Two real virtual machines (QEMU, without hardware acceleration, so far slower than usual) were used as well:

- **Ubuntu 18.04 with 1 GB of memory:** `--minimal`, a scan, `argus-web enable`, a restart, after which the page answered without anyone signing in,
  then `disable` and `--uninstall`.
- **Ubuntu 24.04 with 2 GB:** the install in a terminal with its questions, a restart in the middle of it, and the web page opened from
  the host through a forwarded port, as described for VirtualBox, before and after the restart.

When things go wrong: no internet, a refused question, no sudo, and a disk with less than 1 GB, packages with missing parts and an interrupted installation were tried in a terminal. The installer
repaired the last two by itself and said what to do for the others.

**Not covered:** VirtualBox itself, computers with an ARM processor, and Linux Mint or other relatives. `--dynamic`, `--docker` and
`--advanced` were last run with version 1.0.2.

## Tools on a real app

| What | How |
|---|---|
| Android static tools, all 13 | InsecureBankv2 and UnCrackable-L2. Retire.js: an APK with jQuery 2.1.4 and AngularJS 1.5.0 added |
| iOS static tools | UnCrackable-L1.ipa and DVIA-v2.ipa |
| Extracted data | Six real apps, among them NewPipe, Thunderbird and Wikipedia (110 MB), and a small app with planted values |
| Protections table | Two Android and three iOS practice apps. Position-independent code, canaries, ARC and symbols agreed with MobSF |
| MobSF 4.7.2 | Both kinds of app, on the server `argus mobsf start` creates |
| Ghidra 12.2 | UnCrackable-L2 and the IPA |
| Appshark 0.1.2, Mariana Trench 1.0.8 | InsecureBankv2. Mariana Trench found 5 issues, including an SQL injection |

## On a device

The device was Android 9 (x86-64), rooted, in an emulator without hardware acceleration.

- **Pinning bypass:** a test app with OkHttp pinning and its own trust manager refused the proxy before and accepted it
  after. The recorded traffic was complete and the device's old proxy setting was put back.
- **Patched APK:** the same app rebuilt with `argus patch --gadget` accepted the proxy without a Frida server.
- **Flutter:** the certificate check was located correctly, compared with Flutter's own debug symbols, in the arm64 and x64
  engines of Flutter 3.50.4, and changed in a running x64 process. A complete Flutter app was not tested.
- Drozer found the SQL injection and the open provider in InsecureBankv2. The storage check found planted credentials.
  objection listed the activities, and RMS was reachable from this computer only.

## The web version

| What | How |
|---|---|
| Install with `--minimal --both`, start, sign in over HTTPS, upload, built-in scan | Fresh containers of Kali (Python 3.14), Parrot (3.13), Ubuntu 24.04 (3.12) and 22.04 (3.10) |
| Full scans, with MobSF 4.7.2 | InsecureBankv2 and UnCrackable-L1.ipa |
| Every page | Chrome, in light and dark, and at the width of a phone |
| Extracted data | InsecureBankv2, and a small app made for this with planted keys, a password, a PIN, emails and a phone number |
| MobSF started from the Tools page | Docker on one machine |
| MobSF tab with the whole report, 30 December 2026 | InsecureBankv2, AndroGoat, UnCrackable-L2 and UnCrackable-L1.ipa with MobSF 4.7.2, in Chrome; also with MobSF stopped, and while it starts |
| Missing Python packages | Installed by `argus-web` itself; with no package index it prints the reason and the command |

**Not tested:** device phases and outside services started from the web, updating an outdated tool or Argus itself from the Tools
page, Firefox and Safari, and the nginx and SSH tunnel examples in [WEB.md](WEB.md).

## Only tested with stand-ins

| What | Why |
|---|---|
| Updating to a newer Argus with `argus update` | It needs a published release; 1.0.2 is the first version that can do it |
| VirusTotal, Koodous, Pithus, OSV | No accounts, and the services were not reachable. A local server plays their documented answers |
| Frida, objection, RMS and bagbak on an iPhone | No jailbroken device |
| IDA Pro | No license |
| AppSweep | No account |
| Downloading `android.jar` for Mariana Trench | Google's download server was not reachable; another copy was used |
| Physical Android phones, and Android 10 or later | None available |

## Automated tests

`pytest` runs without security tools, a device or a network, in under a minute. Tools are replaced by small programs that
print output recorded from the real ones. `pytest -m slow` runs the real tools on sample apps; see
[CONTRIBUTING.md](CONTRIBUTING.md). GitHub Actions runs the unit tests on Python 3.10 to 3.14 and installs Argus in a
container of each supported system.

| Requirement | Tests |
|---|---|
| TC-01 to TC-03, T02: input | `test_archive.py`, `test_bad_input_exits_one_and_runs_nothing` |
| TC-04: authorization | `test_wizard_declined_authorization_writes_nothing`, `test_nothing_runs_without_authorization` |
| TC-05, T05: time limits | `test_subprocess_timeout_is_recorded_and_others_continue`, `test_backstop_stops_a_tool_that_ignores_its_timeout`, `test_timeout_kills_grandchildren` |
| TC-06: isolation | `test_exception_is_isolated`, `test_garbage_from_any_tool_fails_only_that_phase` |
| TC-07 to TC-11, T03, T04: skipping | `test_skip_reasons`, `test_every_missing_tool_is_skipped_with_a_hint` |
| TC-12, TC-13, T10 to T12, T20 to T22: misconfiguration | `test_vulnerable_apk`, `test_vulnerable_ipa`, and the clean and edge cases in `test_checks.py` |
| TC-14, TC-15, T41: secrets | `test_planted_secrets_in_apk`, `test_plain_file_gives_pattern_and_line`, `test_clean_text_has_no_hits` |
| TC-16, TC-17: versions | `test_version_check`, `test_version_check_without_network` |
| TC-18, TC-19, T30: reports | `test_every_phase_once_with_a_reason_in_every_format`, `test_later_tools_cannot_repeat_a_redacted_secret` |
| TC-20: consent | `test_only_the_service_with_a_key_runs`, `test_nothing_is_sent_without_consent` |
| TC-21: saved settings | `test_saved_choices_are_used_next_time` |
| TC-22: clean installs | The table above, and the `install` job in GitHub Actions |
| TC-23, T13: signing | `test_v1_only_is_flagged`, `test_v2_v3_and_debug_certificate` |
| TC-24: large files | `test_size_caps_are_reported`, `test_zip_bomb_is_bounded` |
| TC-25: tools from settings | `test_a_tool_from_the_settings_file` |
| T01: no target | `test_wizard_skip`, `test_skip_target_is_a_valid_run` |
| T06, T33: repeat and resume | `test_second_run_into_the_same_folder_replaces_the_report`, `test_interrupt_then_resume` |
| T14, T15, T24: real Quark-Engine, APKHunt, ipsw | `test_integration.py` |
| T23: class-dump on Linux | Replaced: `ipsw` does it, so the phase runs instead of being skipped |
| T31, T32: exit codes | `test_exit_codes` |
| T40: nothing installed | `test_every_missing_tool_is_skipped_with_a_hint` |
