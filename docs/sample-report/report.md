# Argus mobile security report

> Authorized testing only. Findings are leads for a person to confirm, not proof of a vulnerability. Secret matches in particular are candidates.

## Target

| | |
|---|---|
| File | InsecureBankv2.apk |
| Type | APK |
| App ID | com.android.insecurebankv2 |
| Version | 1.0 |
| Size | 3,462,429 bytes |
| SHA-256 | b18af2a0e44d7634bbcdf93664d9c78a2695e050393fcfbb5e8b91f902d194a4 |

## Summary

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 1 | 7 | 5 | 27 | 73 |

Started 2026-12-26T13:14:08+00:00, finished 2026-12-26T13:15:41+00:00. Authorization confirmed: yes. Dynamic analysis: off. Outside services: off.

## Phases

| Phase | Status | Time | Findings | Version | Reason |
|---|---|---|---|---|---|
| Misconfiguration check | SUCCESS | 0.0s | 7 |  |  |
| Secret scanner | SUCCESS | 0.3s | 25 |  |  |
| Signing check | SUCCESS | 0.0s | 1 |  |  |
| Technology detection | SUCCESS | 0.0s | 0 |  | completed; no findings |
| Apktool | SUCCESS | 8.5s | 0 | 3.0.3 | completed; no findings |
| JADX | SUCCESS | 28.8s | 0 | 1.5.7 | completed; no findings |
| apksigner | SUCCESS | 0.7s | 0 | 0.9 | completed; no findings |
| APKiD | SUCCESS | 1.0s | 1 | 3.2.0 |  |
| radare2 | SKIPPED | 0.0s | 0 |  | the APK has no native libraries |
| Quark-Engine | SUCCESS | 11.4s | 64 | 26.12.1 |  |
| mobsfscan | SUCCESS | 8.3s | 11 | 1.2.0 |  |
| TruffleHog | SUCCESS | 3.0s | 2 | 3.101.0 |  |
| ohmyg0sh | DISABLED | 0.0s | 0 |  | turned off by the user |
| APKHunt | DISABLED | 0.0s | 0 |  | turned off by the user |
| AndroBugs | DISABLED | 0.0s | 0 |  | turned off by the user |
| StaCoAn | SUCCESS | 8.6s | 2 | 0.90 |  |
| ipsw | SKIPPED | 0.0s | 0 |  | supports ios; the target is android |
| rcodesign | SKIPPED | 0.0s | 0 |  | supports ios; the target is android |
| MobSF | SKIPPED | 0.0s | 0 |  | no API key configured for mobsf |
| VirusTotal | SKIPPED | 0.0s | 0 |  | sends data to an outside service and this run is offline |
| Koodous | SKIPPED | 0.0s | 0 |  | sends data to an outside service and this run is offline |
| Pithus | SKIPPED | 0.0s | 0 |  | sends data to an outside service and this run is offline |
| OSV | SKIPPED | 0.0s | 0 |  | sends data to an outside service and this run is offline |
| Install on device | SKIPPED | 0.0s | 0 |  | dynamic analysis was not enabled for this run |
| Frida | SKIPPED | 0.0s | 0 |  | dynamic analysis was not enabled for this run |
| mitmproxy | SKIPPED | 0.0s | 0 |  | dynamic analysis was not enabled for this run |
| objection | SKIPPED | 0.0s | 0 |  | dynamic analysis was not enabled for this run |
| Drozer | SKIPPED | 0.0s | 0 |  | dynamic analysis was not enabled for this run |
| Storage on device | SKIPPED | 0.0s | 0 |  | dynamic analysis was not enabled for this run |
| RMS | SKIPPED | 0.0s | 0 |  | advanced phase, off by default; turn it on with --enable rms |
| bagbak | SKIPPED | 0.0s | 0 |  | supports ios; the target is android |
| Ghidra | SKIPPED | 0.0s | 0 |  | advanced phase, off by default; turn it on with --enable ghidra |
| Mariana Trench | SKIPPED | 0.0s | 0 |  | advanced phase, off by default; turn it on with --enable mariana-trench |
| Appshark | SKIPPED | 0.0s | 0 |  | advanced phase, off by default; turn it on with --enable appshark |
| IDA Pro | SKIPPED | 0.0s | 0 |  | advanced phase, off by default; turn it on with --enable ida |
| AppSweep | SKIPPED | 0.0s | 0 |  | advanced phase, off by default; turn it on with --enable appsweep |

## About the app

| | |
|---|---|
| Signature schemes | v1 |
| Frameworks | native |
| Minimum SDK | 15 |
| Target SDK | 22 |
| Architectures | none |
| Permissions | ACCESS\_COARSE\_LOCATION, ACCESS\_NETWORK\_STATE, GET\_ACCOUNTS, INTERNET, READ\_CALL\_LOG, READ\_CONTACTS, READ\_EXTERNAL\_STORAGE, READ\_PHONE\_STATE, READ\_PROFILE, SEND\_SMS, USE\_CREDENTIALS, WRITE\_EXTERNAL\_STORAGE |
| Signer | CN=Dinesh Shetty, OU=Services, O=SI, L=Boston, ST=MA |
| Compiler | dx (possible dexmerge) |
| Quark threat level | High Risk (score 2) |

## Findings

### Critical (1)

#### App is debuggable

- Source: misconfig (`CHECK_DEBUGGABLE`)
- Location: `AndroidManifest.xml`
- Evidence: `android:debuggable="true"`
- References: MASVS-RESILIENCE-2 · CWE-489
- Detail: Anyone with USB access can attach a debugger and read the app's private data.
- Fix: Remove android:debuggable from release builds.

### High (7)

#### Unencrypted HTTP traffic is allowed by default

- Source: misconfig (`CHECK_CLEARTEXT`)
- Location: `AndroidManifest.xml`
- Evidence: `targetSdkVersion 22 is below 28 and neither usesCleartextTraffic nor a Network Security Config is set`
- References: MASVS-NETWORK-1 · CWE-319
- Fix: Target API 28 or higher, or set usesCleartextTraffic to false.

#### Exported activities without a permission (4)

- Source: misconfig (`CHECK_EXPORTED`)
- Location: `AndroidManifest.xml`
- Evidence: `com.android.insecurebankv2.PostLogin, com.android.insecurebankv2.DoTransfer, com.android.insecurebankv2.ViewStatement, com.android.insecurebankv2.ChangePassword`
- References: MASVS-PLATFORM-1 · CWE-926
- Detail: Any app on the device can start or call these components.
- Fix: Set android:exported="false", or require a signature-level permission.

#### Exported receivers without a permission (1)

- Source: misconfig (`CHECK_EXPORTED`)
- Location: `AndroidManifest.xml`
- Evidence: `com.android.insecurebankv2.MyBroadCastReceiver`
- References: MASVS-PLATFORM-1 · CWE-926
- Detail: Any app on the device can start or call these components.
- Fix: Set android:exported="false", or require a signature-level permission.

#### Exported providers without a permission (1)

- Source: misconfig (`CHECK_EXPORTED`)
- Location: `AndroidManifest.xml`
- Evidence: `com.android.insecurebankv2.TrackUserContentProvider`
- References: MASVS-PLATFORM-1 · CWE-926
- Detail: Any app on the device can start or call these components.
- Fix: Set android:exported="false", or require a signature-level permission.

#### App installs on outdated Android versions (minSdkVersion 15)

- Source: misconfig (`CHECK_MIN_SDK`)
- Location: `AndroidManifest.xml`
- Evidence: `android:minSdkVersion="15"`
- References: MASVS-CODE-1 · CWE-1104
- Fix: Raise minSdkVersion to 24 or higher.

#### Cbc padding oracle

- Source: mobsfscan (`cbc_padding_oracle`)
- Location: `com/android/insecurebankv2/CryptoClass.java:28, com/android/insecurebankv2/CryptoClass.java:36`
- Evidence: `Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");`
- References: MSTG-CRYPTO-3 · CWE-649
- Detail: The App uses the encryption mode CBC with PKCS5/PKCS7 padding. This configuration is vulnerable to padding oracle attacks.

#### APK is signed only with the old v1 scheme

- Source: signing (`CHECK_SIGNING_V1_ONLY`)
- Evidence: `schemes: v1`
- References: MASVS-RESILIENCE-2 · CWE-347
- Detail: v1 does not cover the whole file. On Android 5.0 to 8.0 code can be added without breaking the signature (Janus, CVE-2017-13156).
- Fix: Sign with v2 and v3 as well.

### Medium (5)

#### App data can be backed up

- Source: misconfig (`CHECK_ALLOW_BACKUP`)
- Location: `AndroidManifest.xml`
- Evidence: `android:allowBackup="true"`
- References: MASVS-STORAGE-2 · CWE-530
- Fix: Set android:allowBackup="false", or exclude sensitive files with dataExtractionRules.

#### Default http client tls

- Source: mobsfscan (`default_http_client_tls`)
- Location: `com/android/insecurebankv2/ChangePassword.java:104, com/android/insecurebankv2/DoLogin.java:97, com/android/insecurebankv2/DoTransfer.java:102, com/android/insecurebankv2/DoTransfer.java:215`
- Evidence: `HttpClient httpclient = new DefaultHttpClient();`
- References: MSTG-NETWORK-2 · CWE-757
- Detail: DefaultHTTPClient() with default constructor is not compatible with TLS 1.2.

#### Hardcoded api key

- Source: mobsfscan (`hardcoded_api_key`)
- Location: `com/android/insecurebankv2/CryptoClass.java:22`
- Evidence: `Stri…[redacted]`
- References: MSTG-STORAGE-14 · CWE-798
- Detail: A hardcoded Key is identified.

#### Hardcoded password

- Source: mobsfscan (`hardcoded_password`)
- Location: `com/android/insecurebankv2/ChangePassword.java:45, com/android/insecurebankv2/ChangePassword.java:141`
- Evidence: `priv…[redacted]`
- References: MSTG-STORAGE-14 · CWE-798
- Detail: A hardcoded password in plain text is identified.

#### Honeycomb credential (unverified candidate)

- Source: trufflehog (`trufflehog-honeycomb`)
- Location: `classes.dex:39218`
- Evidence: `Draw…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

### Low (27)

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `+TvL…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `2RUi…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `3mNw…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `3oID…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `4xZN…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `6NX7…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `AK+A…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `An1X…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `ByD3…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `EwZM…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `FaKw…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `Fych…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `GAtG…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `KglV…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `M/9M…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `MU3V…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `PrVD…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `SxPd…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `VECo…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `Y6D/…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `Z17l…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `cs4+…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `eRIY…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `gcr/…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### High-entropy string (candidate)

- Source: secrets (`CHECK_SECRET_SWEEP:high-entropy`)
- Location: `classes.dex`
- Evidence: `ir8b…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### Keyword match: ServerSocket\|net.ServerSocket\|connect\[(\]\[)\]

- Source: stacoan (`stacoan-keyword`)
- Evidence: `1 matches, importance 60 of 100`

#### Honeycomb credential (unverified candidate)

- Source: trufflehog (`trufflehog-honeycomb`)
- Location: `android/support/v4/net/ConnectivityManagerCompat.java:13`
- Evidence: `isAc…[redacted]`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

### Info (73)

#### Emulator detection

- Source: apkid (`apkid-anti_vm`)
- Location: `classes.dex`
- Evidence: `Build.MANUFACTURER check, Build.MODEL check, Build.PRODUCT check`
- References: MASVS-RESILIENCE-3

#### Android certificate pinning

- Source: mobsfscan (`android_certificate_pinning`)
- References: MSTG-NETWORK-4 · CWE-295
- Detail: This app does not use a TLS/SSL certificate or public key pinning in code to detect or prevent MITM attacks in secure communication channel. Please verify if pinning is enabled in \`network\_security\_config.xml\`.

#### Android certificate transparency

- Source: mobsfscan (`android_certificate_transparency`)
- References: MSTG-NETWORK-4 · CWE-295
- Detail: This app does not enforce TLS Certificate Transparency that helps to detect SSL certificates that have been mistakenly issued by a certificate authority or maliciously acquired from an otherwise unimpeachable certificate authority.

#### Android detect tapjacking

- Source: mobsfscan (`android_detect_tapjacking`)
- References: MSTG-PLATFORM-9 · CWE-200
- Detail: This app does not have capabilities to prevent tapjacking attacks. An attacker can hijack the user's taps and tricks him into performing some critical operations that he did not intend to.

#### Android logging

- Source: mobsfscan (`android_logging`)
- Location: `com/android/insecurebankv2/ChangePassword.java:69, com/android/insecurebankv2/ChangePassword.java:128, com/android/insecurebankv2/DoTransfer.java:159, com/android/insecurebankv2/DoTransfer.java:178, com/android/insecurebankv2/MyBroadCastReceiver.java:31 and 1 more`
- Evidence: `System.out.println("newpassword=" + this.uname);`
- References: MSTG-STORAGE-3 · CWE-532
- Detail: The App logs information. Please ensure that sensitive information is never logged.

#### Android prevent screenshot

- Source: mobsfscan (`android_prevent_screenshot`)
- References: MSTG-STORAGE-9 · CWE-200
- Detail: This app does not have capabilities to prevent against Screenshots from Recent Task History/ Now On Tap etc.

#### Android root detection

- Source: mobsfscan (`android_root_detection`)
- References: MSTG-RESILIENCE-1 · CWE-919
- Detail: This app does not have root detection capabilities. Running a sensitive application on a rooted device questions the device integrity and affects users data.

#### Android safetynet api

- Source: mobsfscan (`android_safetynet_api`)
- References: MSTG-RESILIENCE-1 · CWE-353
- Detail: This app does not uses SafetyNet Attestation API that provides cryptographically-signed attestation, assessing the device's integrity. This check helps to ensure that the servers are interacting with the genuine app running on a genuine Android device. 

#### Read data and put it into a buffer stream

- Source: quark (`quark-00012`)
- Evidence: `confidence 100%; labels: file`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get location info of the device and put it to JSON object

- Source: quark (`quark-00016`)
- Evidence: `confidence 100%; labels: location, collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Find a method from given class name, usually for reflection

- Source: quark (`quark-00019`)
- Evidence: `confidence 100%; labels: reflection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get absolute path of the file and store in string

- Source: quark (`quark-00020`)
- Evidence: `confidence 100%; labels: file`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Monitor the general action to be performed

- Source: quark (`quark-00025`)
- Evidence: `confidence 100%; labels: reflection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Method reflection

- Source: quark (`quark-00026`)
- Evidence: `confidence 100%; labels: reflection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get specific method from other Dex files

- Source: quark (`quark-00027`)
- Evidence: `confidence 100%; labels: reflection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Connect to the remote server through the given URL

- Source: quark (`quark-00030`)
- Evidence: `confidence 100%; labels: network`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Query the current data network type

- Source: quark (`quark-00034`)
- Evidence: `confidence 100%; labels: collection, network`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get resource file from res/raw directory

- Source: quark (`quark-00036`)
- Evidence: `confidence 100%; labels: reflection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Send notification

- Source: quark (`quark-00037`)
- Evidence: `confidence 100%; labels: control`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Query the phone number

- Source: quark (`quark-00038`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Method reflection

- Source: quark (`quark-00046`)
- Evidence: `confidence 100%; labels: reflection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Implicit intent(view a web page, make a phone call, etc.) via setData

- Source: quark (`quark-00051`)
- Evidence: `confidence 100%; labels: control`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Modify voice volume

- Source: quark (`quark-00056`)
- Evidence: `confidence 100%; labels: control`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Implicit intent(view a web page, make a phone call, etc.)

- Source: quark (`quark-00063`)
- Evidence: `confidence 100%; labels: control`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Read sensitive data(SMS, CALLLOG, etc)

- Source: quark (`quark-00077`)
- Evidence: `confidence 100%; labels: collection, sms, calllog, calendar`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Connect to a URL and receive input stream from the server

- Source: quark (`quark-00089`)
- Evidence: `confidence 80%; labels: command, network`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Retrieve data from broadcast

- Source: quark (`quark-00091`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Connect to a URL and read data from it

- Source: quark (`quark-00094`)
- Evidence: `confidence 100%; labels: command, network`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Connect to a URL and set request method

- Source: quark (`quark-00096`)
- Evidence: `confidence 100%; labels: command, network`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Read the input stream from given URL

- Source: quark (`quark-00108`)
- Evidence: `confidence 100%; labels: network, command`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Connect to a URL and get the response code

- Source: quark (`quark-00109`)
- Evidence: `confidence 100%; labels: network, command`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Load class from given class name

- Source: quark (`quark-00141`)
- Evidence: `confidence 100%; labels: reflection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Instantiate new object using reflection, possibly used for dexClassLoader 

- Source: quark (`quark-00157`)
- Evidence: `confidence 100%; labels: reflection, dexClassLoader`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Query a URI and check the result

- Source: quark (`quark-00187`)
- Evidence: `confidence 100%; labels: collection, sms, calllog, calendar`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Query a URI and append the result into a string

- Source: quark (`quark-00190`)
- Evidence: `confidence 80%; labels: collection, sms, calllog, calendar`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Send a SMS message

- Source: quark (`quark-00193`)
- Evidence: `confidence 100%; labels: sms`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Make a phone call

- Source: quark (`quark-00202`)
- Evidence: `confidence 80%; labels: control`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Put a phone number into an intent

- Source: quark (`quark-00203`)
- Evidence: `confidence 100%; labels: control`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Query device data with ContentResolver

- Source: quark (`quark-00212`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get device latitude and check if logging is enabled

- Source: quark (`quark-00213`)
- Evidence: `confidence 80%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get device time and longitude

- Source: quark (`quark-00214`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Query device data with ContentResolver and obtain the number of results

- Source: quark (`quark-00215`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Query device data with ContentResolver and obtain the number of results

- Source: quark (`quark-00216`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get secure system settings and log warning messages

- Source: quark (`quark-00217`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Query device data with ContentResolver

- Source: quark (`quark-00218`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Query device data with ContentResolver

- Source: quark (`quark-00219`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Query device data with ContentResolver and a URI parsed from a string

- Source: quark (`quark-00222`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Check for network connectivity

- Source: quark (`quark-00224`)
- Evidence: `confidence 100%; labels: collection, network`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Start a background service

- Source: quark (`quark-00225`)
- Evidence: `confidence 100%; labels: control`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Check for network connectivity

- Source: quark (`quark-00226`)
- Evidence: `confidence 100%; labels: collection, network`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Start a background service

- Source: quark (`quark-00227`)
- Evidence: `confidence 100%; labels: control`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Access PackageManager and check for network connectivity

- Source: quark (`quark-00228`)
- Evidence: `confidence 100%; labels: collection, applications, network`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Start a background service

- Source: quark (`quark-00230`)
- Evidence: `confidence 100%; labels: control`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get the package info of a particular app

- Source: quark (`quark-00231`)
- Evidence: `confidence 100%; labels: collection, applications`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Create an intent based on the info from PackageManager

- Source: quark (`quark-00232`)
- Evidence: `confidence 100%; labels: applications, control`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Monitor incoming SMS message

- Source: quark (`quark-00234`)
- Evidence: `confidence 80%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Monitor outgoing phone call

- Source: quark (`quark-00235`)
- Evidence: `confidence 80%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Write data to file

- Source: quark (`quark-00236`)
- Evidence: `confidence 100%; labels: collection, file`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Connect to a URL and read data from it

- Source: quark (`quark-00243`)
- Evidence: `confidence 100%; labels: command, network, file`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Install other APKs from file

- Source: quark (`quark-00245`)
- Evidence: `confidence 80%; labels: reflection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Create a UI layout from XML

- Source: quark (`quark-00250`)
- Evidence: `confidence 100%; labels: screen`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Listen for user clicks on a UI element

- Source: quark (`quark-00251`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get the navigation bar height

- Source: quark (`quark-00252`)
- Evidence: `confidence 100%; labels: screen`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get the status bar height

- Source: quark (`quark-00257`)
- Evidence: `confidence 100%; labels: screen`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Get application info and label

- Source: quark (`quark-00265`)
- Evidence: `confidence 100%; labels: applications, collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Allocate canvas

- Source: quark (`quark-00268`)
- Evidence: `confidence 100%; labels: screen`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Capture view

- Source: quark (`quark-00270`)
- Evidence: `confidence 100%; labels: screen`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Accessing sensitive data from content provider

- Source: quark (`quark-00271`)
- Evidence: `confidence 100%; labels: collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Send HTTP POST request and receive response

- Source: quark (`quark-00273`)
- Evidence: `confidence 100%; labels: network, http, command`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Invoke method dynamically via reflection

- Source: quark (`quark-00276`)
- Evidence: `confidence 100%; labels: reflection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Request the user to activate device administrator

- Source: quark (`quark-00284`)
- Evidence: `confidence 80%; labels:`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Read whether a contact in the contact list has a phone number

- Source: quark (`quark-00285`)
- Evidence: `confidence 80%; labels: contact, collection`
- Detail: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.

#### Keyword match: passw(d\|ord)?

- Source: stacoan (`stacoan-keyword`)
- Evidence: `14 matches, importance 10 of 100`

## Tool versions

| Tool | Version | License |
|---|---|---|
| Apktool | 3.0.3 | Apache-2.0 |
| JADX | 1.5.7 | Apache-2.0 |
| apksigner | 0.9 | Apache-2.0 |
| APKiD | 3.2.0 | GPL-3.0 or commercial |
| Quark-Engine | 26.12.1 | GPL-3.0 |
| mobsfscan | 1.2.0 | LGPL-3.0 |
| TruffleHog | 3.101.0 | AGPL-3.0 |
| StaCoAn | 0.90 | MIT |

## Raw output

Tool output is not redacted. Treat this folder as confidential.

- Apktool: `argus-results/com.android.insecurebankv2-20261226-131430/artifacts/apktool/decoded`
- JADX: `argus-results/com.android.insecurebankv2-20261226-131430/artifacts/jadx/out/sources`
- Quark-Engine: `argus-results/com.android.insecurebankv2-20261226-131430/artifacts/quark/quark.json`
- mobsfscan: `argus-results/com.android.insecurebankv2-20261226-131430/artifacts/mobsfscan/mobsfscan.json`
- TruffleHog: `argus-results/com.android.insecurebankv2-20261226-131430/artifacts/unpacked`
- StaCoAn: `argus-results/com.android.insecurebankv2-20261226-131430/artifacts/stacoan/target_apk/report/start.html`
