# Testing on a device

Nothing here runs unless you pass `--dynamic` (or answer yes) **and** Argus confirms the device. Use a test device with
test accounts: these phases start the app, change the device's proxy for a while and read the app's private files.

## Android

You need `adb` and a rooted phone or an emulator. An Android Studio image without Google Play allows `adb root`.

```bash
argus install dynamic          # Frida, objection, mitmproxy, Drozer, RMS
argus device status            # is there a usable device?
argus device setup             # copy the matching Frida server to it and start it
argus device setup --drozer    # and install the Drozer agent
argus scan app.apk --dynamic
argus device stop              # stop the Frida server and remove it
```

Use the app while the scan says it is watching. Each watching phase lasts 60 seconds; set `dynamic_seconds` for more.

| Phase | What it does |
|---|---|
| `install-app` | Installs the APK if the app is not there |
| `frida` | Records cryptography, storage, web view and network calls |
| `mitmproxy` | Routes the device through a proxy, bypasses pinning, records requests, then puts the old proxy setting back |
| `objection` | Lists folders, activities and key store entries |
| `drozer` | Tries exported components and content providers, including SQL injection and path traversal |
| `device-storage` | Looks for credentials in the app's private files and the system log |
| `rms` | Opens the RMS web interface for manual work. Off until `--enable rms` |

## Certificate pinning

There are three ways, from least to most effort:

1. **Frida, during a scan.** The `mitmproxy` phase loads Argus's bypass. It covers the system trust manager, OkHttp,
   `HttpsURLConnection`, web views, Network Security Config, native BoringSSL and OpenSSL, and Flutter.
2. **A patched copy, without root.** `argus patch app.apk --gadget` builds Frida and the bypass into a test copy and signs
   it. `argus patch app.apk` alone only makes the app trust certificates you installed. Uninstall the original first.
3. **By hand.** The scripts are in `src/argus_mobile/data/frida` and can be loaded with Frida directly.

An app that checks its own signature or looks for Frida can still refuse to work. That is a result worth reporting.

### Flutter

Flutter has its own TLS code inside `libflutter.so`, so ordinary scripts do nothing. Argus finds the certificate check by
analyzing the library, so it does not depend on a list of Flutter versions. It works for 64-bit ARM and x86-64. 32-bit ARM
is not supported.

Flutter also ignores the system proxy. After the bypass, send its traffic to mitmproxy yourself, for example with a VPN app
that forwards to a proxy, or an `iptables` rule on the rooted device.

## iPhone and iPad

Linux controls the device; it cannot replace one. You need a jailbroken device on USB with Frida installed from the
jailbreak's package manager.

```bash
argus scan app.ipa --dynamic                      # Frida, objection and bagbak on the device
argus scan decrypted.ipa                          # the copy bagbak saved in artifacts/bagbak
```

App Store apps are encrypted. `bagbak` copies a decrypted one from the device, and scanning that copy gives much better
static results. To record traffic, set the proxy in the device's Wi-Fi settings and run `mitmweb` yourself.

**This part was written against the tools' documentation and tested with stand-ins, not with a real iPhone.** Please open an
issue if something does not match your device.
