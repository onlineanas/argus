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
| MD5 | 5ee4829065640f9c936ac861d1650ffc |
| SHA-1 | 80b53f80a3c9e6bfd98311f5b26ccddcd1bf0a98 |
| SHA-256 | b18af2a0e44d7634bbcdf93664d9c78a2695e050393fcfbb5e8b91f902d194a4 |

## Summary

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 1 | 9 | 6 | 4 | 11 |

Started 2026-12-26T14:40:54+00:00, finished 2026-12-26T14:40:54+00:00. Authorization confirmed: yes. Dynamic analysis: off. Outside services: off.

### OWASP Mobile Top 10 (2024)

| | Risk | Findings |
|---|---|---|
| M1 | Improper Credential Usage | 3 |
| M2 | Inadequate Supply Chain Security | 1 |
| M3 | Insecure Authentication/Authorization | 1 |
| M4 | Insufficient Input/Output Validation | 0 |
| M5 | Insecure Communication | 2 |
| M6 | Inadequate Privacy Controls | 1 |
| M7 | Insufficient Binary Protections | 1 |
| M8 | Security Misconfiguration | 7 |
| M9 | Insecure Data Storage | 0 |
| M10 | Insufficient Cryptography | 2 |

## App details

| | |
|---|---|
| Name | InsecureBankv2 |
| Build | 1 |
| Oldest system | 15 (Android 4.0.3) |
| Built for | 22 (Android 5.1) |
| Starts with | com.android.insecurebankv2.LoginActivity |
| Permissions | android.permission.ACCESS\_COARSE\_LOCATION, android.permission.GET\_ACCOUNTS, android.permission.READ\_CALL\_LOG, android.permission.READ\_CONTACTS, android.permission.READ\_EXTERNAL\_STORAGE, android.permission.READ\_PHONE\_STATE, android.permission.SEND\_SMS, android.permission.WRITE\_EXTERNAL\_STORAGE, android.permission.ACCESS\_NETWORK\_STATE, android.permission.INTERNET, android.permission.READ\_PROFILE, android.permission.USE\_CREDENTIALS |
| Signature schemes | v1 |
| Certificate | CN=Dinesh Shetty,OU=Services,O=SI,L=Boston,ST=MA |
| Certificate SHA-256 | 8092db81ae717486631a1534977def465ee112903e1553d38d41df8abd57a375 |
| Signature schemes | v1 |
| Frameworks | native |
| Minimum SDK | 15 |
| Target SDK | 22 |
| Architectures | none |
| Permissions | ACCESS\_COARSE\_LOCATION, ACCESS\_NETWORK\_STATE, GET\_ACCOUNTS, INTERNET, READ\_CALL\_LOG, READ\_CONTACTS, READ\_EXTERNAL\_STORAGE, READ\_PHONE\_STATE, READ\_PROFILE, SEND\_SMS, USE\_CREDENTIALS, WRITE\_EXTERNAL\_STORAGE |
| Signer | CN=Dinesh Shetty, OU=Services, O=SI, L=Boston, ST=MA |
| Compiler | dx (possible dexmerge) |
| Quark threat level | High Risk (score 2) |
| Shortened names | 0% of the app's own classes |
| MobSF security score | 40 of 100 |
| Trackers | 3 |

## Protections

| Protection | State | Detail |
|---|---|---|
| Certificate pinning | Missing | No pins in the configuration or the app's own code |
| Encrypted traffic only | Missing | targetSdkVersion 22 is below 28 and neither usesCleartextTraffic nor a Network Security Config is set |
| Certificates added by the user are not trusted | Present |  |
| Screenshots blocked | Missing | FLAG\_SECURE is not set in the app's own code |
| Root detection | Present | com/android/insecurebankv2/PostLogin.java:56 |
| Protection against overlays | Missing | Touches through other windows are not filtered |
| Obfuscated names (ProGuard, R8) | Missing | 0 of 12 classes of the app have shortened names (0%) |
| Debugging turned off | Missing | android:debuggable="true" |
| Backups turned off | Missing | android:allowBackup="true" |

## Extracted data

### Encryption keys (1)

| Value | What it is | Where |
|---|---|---|
| This…\[redacted\] | Encryption key, salt or start value stored as key (likely). Anyone who opens the app can decrypt what this protects. | com/android/insecurebankv2/CryptoClass.java:22 |

### API keys (2)

| Value | What it is | Where |
|---|---|---|
| Draw…\[redacted\] | Honeycomb Credential (best guess). TruffleHog knows this format. Confirm by hand that it is real. | classes.dex:39218 |
| isAc…\[redacted\] | Honeycomb Credential (best guess). TruffleHog knows this format. Confirm by hand that it is real. | android/support/v4/net/ConnectivityManagerCompat.java:13 |

### User names and personal names (1)

| Value | What it is | Where |
|---|---|---|
| devadmin | stored as username (likely). The code treats this name differently from others. It may be a leftover test or back door account. | com/android/insecurebankv2/DoLogin.java:103 |

### Email addresses (1)

| Value | What it is | Where |
|---|---|---|
| android@android.com | Can be used for phishing or to find accounts. | com/google/android/gms/common/zzc.java:568, com/google/android/gms/common/zzc.java:582 |

### IP addresses (1)

| Value | What it is | Where |
|---|---|---|
| 10.0.2.2 | An address inside someone's network. | res/layout/activity\_file\_pref.xml |

### Domains (20)

| Value | What it is | Where |
|---|---|---|
| accounts.google.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:10 |
| csi.gstatic.com |  | com/google/android/gms/internal/zzbz.java:34 |
| goo.gl |  | com/google/android/gms/analytics/AnalyticsReceiver.java:53, com/google/android/gms/analytics/CampaignTrackingReceiver.java:42, com/google/android/gms/analytics/CampaignTrackingReceiver.java:64 and 7 more |
| googleads.g.doubleclick.net |  | com/google/android/gms/internal/zzan.java:9, com/google/android/gms/internal/zzbz.java:11, com/google/android/gms/internal/zzbz.java:29 and 2 more |
| login.live.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:12 |
| login.yahoo.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:15 |
| plus.google.com |  | com/google/android/gms/common/internal/zzm.java:10 |
| schema.org |  | com/google/android/gms/appindexing/Action.java:11, com/google/android/gms/appindexing/Action.java:12, com/google/android/gms/appindexing/Action.java:13 and 7 more |
| ssl.google-analytics.com |  | com/google/android/gms/analytics/internal/zzy.java:24 |
| twitter.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:14 |
| www.facebook.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:9 |
| www.google-analytics.com |  | com/google/android/gms/internal/zzqi.java:9, com/google/android/gms/analytics/internal/zzy.java:23 |
| www.google.com |  | com/google/android/gms/internal/zzgk.java:79 |
| www.googleapis.com |  | com/google/android/gms/drive/Drive.java:22, com/google/android/gms/drive/Drive.java:23, com/google/android/gms/common/Scopes.java:5 and 7 more |
| www.googletagmanager.com |  | com/google/android/gms/tagmanager/zzs.java:5 |
| www.linkedin.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:11 |
| www.paypal.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:13 |
| ad.doubleclick.net |  | com/google/android/gms/internal/zzan.java:11 |
| google-analytics.com |  | com/google/android/gms/analytics/zzb.java:95 |
| mobileads.google.com |  | com/google/android/gms/internal/zzie.java:124, com/google/android/gms/internal/zzie.java:189 |

### URLs (55)

| Value | What it is | Where |
|---|---|---|
| http://goo.gl/8Rd3yj | Not encrypted. Others on the network can read and change it. | com/google/android/gms/analytics/AnalyticsReceiver.java:53, com/google/android/gms/analytics/CampaignTrackingReceiver.java:42, com/google/android/gms/analytics/CampaignTrackingReceiver.java:64 and 7 more |
| http://goo.gl/naFqQk | Not encrypted. Others on the network can read and change it. | com/google/android/gms/analytics/internal/zza.java:116 |
| http://plus.google.com/ | Not encrypted. Others on the network can read and change it. | com/google/android/gms/common/internal/zzm.java:10 |
| http://schema.org/ActivateAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:14 |
| http://schema.org/ActiveActionStatus | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:11 |
| http://schema.org/AddAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:15 |
| http://schema.org/BookmarkAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:16 |
| http://schema.org/CommunicateAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:17 |
| http://schema.org/CompletedActionStatus | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:12 |
| http://schema.org/FailedActionStatus | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:13 |
| http://schema.org/FilmAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:18 |
| http://schema.org/LikeAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:19 |
| http://schema.org/ListenAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:20 |
| http://schema.org/PhotographAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:21 |
| http://schema.org/ReserveAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:22 |
| http://schema.org/SearchAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:23 |
| http://schema.org/ViewAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:24 |
| http://schema.org/WantAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:25 |
| http://schema.org/WatchAction | Not encrypted. Others on the network can read and change it. | com/google/android/gms/appindexing/Action.java:26 |
| http://www.google-analytics.com | Not encrypted. Others on the network can read and change it. | com/google/android/gms/analytics/internal/zzy.java:23 |
| http://www.google.com | Not encrypted. Others on the network can read and change it. | com/google/android/gms/internal/zzgk.java:79 |
| https://accounts.google.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:10 |
| https://csi.gstatic.com/csi |  | com/google/android/gms/internal/zzbz.java:34 |
| https://googleads.g.doubleclick.net/mads/static/mad/sdk/native/mraid/v2/mraid\_app\_banner.js |  | com/google/android/gms/internal/zzbz.java:29 |
| https://googleads.g.doubleclick.net/mads/static/mad/sdk/native/mraid/v2/mraid\_app\_expanded\_banner.js |  | com/google/android/gms/internal/zzbz.java:30 |
| https://googleads.g.doubleclick.net/mads/static/mad/sdk/native/mraid/v2/mraid\_app\_interstitial.js |  | com/google/android/gms/internal/zzbz.java:31 |
| https://googleads.g.doubleclick.net/mads/static/mad/sdk/native/sdk-core-v40.html |  | com/google/android/gms/internal/zzbz.java:11 |
| https://login.live.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:12 |
| https://login.yahoo.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:15 |
| https://ssl.google-analytics.com |  | com/google/android/gms/analytics/internal/zzy.java:24 |
| https://twitter.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:14 |
| https://www.facebook.com |  | com/google/android/gms/auth/api/credentials/IdentityProviders.java:9 |
| https://www.google-analytics.com |  | com/google/android/gms/internal/zzqi.java:9 |
| https://www.googleapis.com/auth/appstate |  | com/google/android/gms/common/Scopes.java:5 |
| https://www.googleapis.com/auth/datastoremobile |  | com/google/android/gms/common/Scopes.java:6 |
| https://www.googleapis.com/auth/drive |  | com/google/android/gms/drive/Drive.java:22 |
| https://www.googleapis.com/auth/drive.appdata |  | com/google/android/gms/common/Scopes.java:7 |
| https://www.googleapis.com/auth/drive.apps |  | com/google/android/gms/drive/Drive.java:23 |
| https://www.googleapis.com/auth/drive.file |  | com/google/android/gms/common/Scopes.java:8 |
| https://www.googleapis.com/auth/fitness.activity.read |  | com/google/android/gms/common/Scopes.java:9 |
| https://www.googleapis.com/auth/fitness.activity.write |  | com/google/android/gms/common/Scopes.java:10 |
| https://www.googleapis.com/auth/fitness.body.read |  | com/google/android/gms/common/Scopes.java:11 |
| https://www.googleapis.com/auth/fitness.body.write |  | com/google/android/gms/common/Scopes.java:12 |
| https://www.googleapis.com/auth/fitness.location.read |  | com/google/android/gms/common/Scopes.java:13 |
| https://www.googleapis.com/auth/fitness.location.write |  | com/google/android/gms/common/Scopes.java:14 |
| https://www.googleapis.com/auth/fitness.nutrition.read |  | com/google/android/gms/common/Scopes.java:15 |
| https://www.googleapis.com/auth/fitness.nutrition.write |  | com/google/android/gms/common/Scopes.java:16 |
| https://www.googleapis.com/auth/games |  | com/google/android/gms/common/Scopes.java:17 |
| https://www.googleapis.com/auth/games.firstparty |  | com/google/android/gms/games/Games.java:67, com/google/android/gms/games/internal/GamesClientImpl.java:2240, com/google/android/gms/games/internal/GamesClientImpl.java:2258 |
| https://www.googleapis.com/auth/plus.login |  | com/google/android/gms/common/Scopes.java:18 |

5 more are in report.json.

### Unidentified random strings (27)

| Value | What it is | Where |
|---|---|---|
| +TvL…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| 2RUi…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| 3mNw…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| 3oID…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| 4xZN…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| 6NX7…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| AK+A…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| An1X…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| ByD3…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| cs4+…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| eRIY…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| EwZM…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| FaKw…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| Fych…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| GAtG…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| gcr/…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| ir8b…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| KglV…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| M/9M…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| MU3V…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| PrVD…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| qfDk…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. |  |
| SxPd…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| VECo…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| w41p…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. |  |
| Y6D/…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |
| Z17l…\[redacted\] | Unknown (best guess). Random looking text with no known format. It may be a key, or harmless data. | classes.dex |

## Findings

### Critical (1)

#### The app can be debugged

- Source: misconfig, mobsf (`CHECK_DEBUGGABLE`)
- What it means: Anyone with the phone in hand can attach a debugger, run code as the app and read its data.
- Location: `AndroidManifest.xml`
- Evidence: `android:debuggable="true"`
- References: M8: Security Misconfiguration · MASVS-RESILIENCE-2 · CWE-489
- Fix: Remove android:debuggable from release builds.

### High (9)

#### Another app can cover this app's screens (StrandHogg)

- Source: mobsf (`mobsf-activity-is-vulnerable-to-strandhogg`)
- What it means: A malicious app can put a fake sign-in screen in front of the real one on older Android versions.
- Location: `com.android.insecurebankv2.PostLogin, com.android.insecurebankv2.DoTransfer, com.android.insecurebankv2.ViewStatement, com.android.insecurebankv2.ChangePassword`
- References: M8: Security Misconfiguration · MASVS-PLATFORM-3 · CWE-1021
- Fix: Raise minSdkVersion to 29 or higher, and set an empty taskAffinity.

#### Content providers open to other apps

- Source: misconfig, mobsf (`CHECK_EXPORTED`)
- What it means: Other apps can read or change the data behind these providers.
- Location: `AndroidManifest.xml, com.android.insecurebankv2.TrackUserContentProvider`
- Evidence: `com.android.insecurebankv2.TrackUserContentProvider`
- References: M8: Security Misconfiguration · MASVS-PLATFORM-1 · CWE-926
- Fix: Set android:exported="false", or require a signature-level permission.

#### Encryption without protection against changes (CBC)

- Source: mobsfscan (`cbc_padding_oracle`)
- What it means: Someone who can change the encrypted data may learn what it says.
- Location: `com/android/insecurebankv2/CryptoClass.java:28, com/android/insecurebankv2/CryptoClass.java:36`
- Evidence: `Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");`
- References: M10: Insufficient Cryptography · MSTG-CRYPTO-3 · CWE-649
- Fix: Use AES in GCM mode.

#### Hardcoded encryption key, salt or start value (key)

- Source: mobsfscan, extract (`CHECK_EXTRACT:crypto-key`)
- What it means: Anyone who opens the app can decrypt what this protects.
- Location: `com/android/insecurebankv2/CryptoClass.java:22`
- Evidence: `This…[redacted]`
- References: M1: Improper Credential Usage · MASVS-CRYPTO-2 · CWE-321
- Fix: Create keys on the device in the Android Keystore or the iOS Keychain.

#### Only the old signature scheme is used (Janus)

- Source: signing, mobsf (`CHECK_SIGNING_V1_ONLY`)
- What it means: On Android 5.0 to 8.0 code can be added to the app without breaking its signature.
- Evidence: `schemes: v1`
- References: M10: Insufficient Cryptography · MASVS-RESILIENCE-2 · CWE-347
- Fix: Sign with v2 and v3 as well.

#### Screens open to other apps

- Source: misconfig, mobsf (`CHECK_EXPORTED`)
- What it means: Other apps can open these screens directly, which may skip the sign-in.
- Location: `AndroidManifest.xml, com.android.insecurebankv2.PostLogin, com.android.insecurebankv2.DoTransfer, com.android.insecurebankv2.ViewStatement, com.android.insecurebankv2.ChangePassword`
- Evidence: `com.android.insecurebankv2.PostLogin, com.android.insecurebankv2.DoTransfer, com.android.insecurebankv2.ViewStatement, com.android.insecurebankv2.ChangePassword`
- References: M8: Security Misconfiguration · MASVS-PLATFORM-1 · CWE-926
- Fix: Set android:exported="false", or require a signature-level permission.

#### Services or receivers open to other apps

- Source: misconfig, mobsf (`CHECK_EXPORTED`)
- What it means: Other apps can start these components and make the app act for them.
- Location: `AndroidManifest.xml, com.android.insecurebankv2.MyBroadCastReceiver`
- Evidence: `com.android.insecurebankv2.MyBroadCastReceiver`
- References: M8: Security Misconfiguration · MASVS-PLATFORM-1 · CWE-926
- Fix: Set android:exported="false", or require a signature-level permission.

#### The app installs on outdated Android versions

- Source: misconfig, mobsf (`CHECK_MIN_SDK`)
- What it means: Those versions no longer get security updates, so known holes in the system stay open.
- Location: `AndroidManifest.xml`
- Evidence: `android:minSdkVersion="15"`
- References: M2: Inadequate Supply Chain Security · MASVS-CODE-1 · CWE-1104
- Fix: Raise minSdkVersion to 24 or higher.

#### Unencrypted traffic is allowed

- Source: misconfig (`CHECK_CLEARTEXT`)
- What it means: Others on the same network can read and change what the app sends over HTTP.
- Location: `AndroidManifest.xml`
- Evidence: `targetSdkVersion 22 is below 28 and neither usesCleartextTraffic nor a Network Security Config is set`
- References: M5: Insecure Communication · MASVS-NETWORK-1 · CWE-319
- Fix: Target API 28 or higher, or set usesCleartextTraffic to false.

### Medium (6)

#### The code treats one user name differently: devadmin

- Source: extract (`CHECK_EXTRACT:special-user`)
- What it means: The code treats this name differently from others. It may be a leftover test or back door account.
- Location: `com/android/insecurebankv2/DoLogin.java:103`
- Evidence: `devadmin`
- References: M3: Insecure Authentication/Authorization · MASVS-AUTH-1 · CWE-489
- Fix: Remove test accounts and special cases from release builds.

#### App data can be copied through a backup

- Source: misconfig, mobsf (`CHECK_ALLOW_BACKUP`)
- What it means: Someone with access to the unlocked phone, or to its backups, can read the app's private files.
- Location: `AndroidManifest.xml`
- Evidence: `android:allowBackup="true"`
- References: M8: Security Misconfiguration · MASVS-STORAGE-2 · CWE-530
- Fix: Set android:allowBackup="false", or exclude sensitive files with dataExtractionRules.

#### Certificate or host name checks are weakened

- Source: mobsfscan (`default_http_client_tls`)
- What it means: Someone on the network can pose as the server and read or change the traffic.
- Location: `com/android/insecurebankv2/ChangePassword.java:104, com/android/insecurebankv2/DoLogin.java:97, com/android/insecurebankv2/DoTransfer.java:102, com/android/insecurebankv2/DoTransfer.java:215`
- Evidence: `HttpClient httpclient = new DefaultHttpClient();`
- References: M5: Insecure Communication · MSTG-NETWORK-2 · CWE-757
- Fix: Remove custom trust managers and host name verifiers and use the system's checks.

#### Honeycomb: Credential

- Source: trufflehog (`trufflehog-honeycomb`)
- What it means: TruffleHog knows this format. Confirm by hand that it is real.
- Location: `classes.dex:39218`
- Evidence: `Draw…[redacted]`
- References: M1: Improper Credential Usage · MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### Privacy trackers

- Source: mobsf (`mobsf-application-contains-privacy-trackers`)
- What it means: Libraries in the app send usage data to other companies.
- References: M6: Inadequate Privacy Controls · MASVS-PRIVACY-1 · CWE-359
- Fix: Remove trackers that are not needed and name the rest in the privacy policy.

#### This app may contain hardcoded secrets

- Source: mobsf (`mobsf-this-app-may-contain-hardcoded-secrets`)
- What it means: The following secrets were identified from the app. Ensure that these are not secrets or private information. "loginscreen\_password" : "Password:" "loginscreen\_username" : "Username:" 2RUi…\[redacted\] 3mNw…\[redacted\] 3oID…\[redacted\] 4xZN…\[redacted\] 6NX7…\[redacted\] AK+A…\[redacted\] cs4+…\[redacted\] eRIY…\[redacted\] EwZM…\[redacted\] FaKw…\[redacted\] Fych…\[redacted\] gcr/…\[redacted\] ir8b…\[redacted\] KglV…\[redacted\] M/9M…\[redacted\] MU3V…\[redacted\] PrVD…\[redacted\] qfDk…\[redacted\] SxPd…\[redacted\] VECo…\[redacted\] w41p…\[redacted\] Y6D/…\[redacted\] Z17l…\[redacted\]

### Low (4)

#### Honeycomb: Credential

- Source: trufflehog (`trufflehog-honeycomb`)
- What it means: TruffleHog knows this format. Confirm by hand that it is real.
- Location: `android/support/v4/net/ConnectivityManagerCompat.java:13`
- Evidence: `isAc…[redacted]`
- References: M1: Improper Credential Usage · MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### Keyword match: ServerSocket\|net.ServerSocket\|connect\[(\]\[)\]

- Source: stacoan (`stacoan-keyword`)
- Evidence: `1 matches, importance 60 of 100`

#### Test or internal systems are named in the app

- Source: extract (`CHECK_EXTRACT:internal-hosts`)
- Location: `res/layout/activity_file_pref.xml`
- Evidence: `10.0.2.2`
- References: M8: Security Misconfiguration · MASVS-CODE-2 · CWE-200
- Fix: Leave addresses of test systems out of release builds.

#### The app's code is not obfuscated

- Source: protections (`no-obfuscation`)
- What it means: Class names are readable, which makes the code easy to study and copy. This is judged from the file alone, so confirm it on a device.
- Evidence: `0 of 12 classes of the app have shortened names (0%)`
- References: M7: Insufficient Binary Protections · MASVS-RESILIENCE-3 · CWE-656
- Fix: Turn on R8 with minifyEnabled true for release builds.

### Info (11)

#### Behaviours seen in the code (64)

- Source: quark (`quark`)
- What it means: A behaviour seen in the code, not a vulnerability. Check that the app has a reason for it.
- Evidence: `Send HTTP POST request and receive response; Query a URI and check the result; Make a phone call; Query device data with ContentResolver; Read data and put it into a buffer stream; Read whether a contact in the contact list has a phone number; Read sensitive data(SMS, CALLLOG, etc); Get device latitude and check if logging is enabled; Allocate canvas; Get absolute path of the file and store in string; Create a UI layout from XML; Get the package info of a particular app; Connect to a URL and receive input stream from the server; Query a URI and append the result into a string; Load class from given class name; Method reflection; Start a background service; Get location info of the device and put it to JSON object; Get application info and label; Connect to a URL and set request method; Put a phone number into an intent; Query device data with ContentResolver and a URI parsed from a string; Monitor the general action to be performed; Read the input stream from given URL; Send notification; Request the user to activate device administrator; Connect to a URL and read data from it; Instantiate new object using reflection, possibly used for dexClassLoader ; Accessing sensitive data from …`

#### Certificate transparency is not enforced

- Source: mobsfscan (`android_certificate_transparency`)
- What it means: This app does not enforce TLS Certificate Transparency that helps to detect SSL certificates that have been mistakenly issued by a certificate authority or maliciously acquired from an otherwise unimpeachable certificate authority.
- References: M5: Insecure Communication · MSTG-NETWORK-4 · CWE-295

#### Data written to the system log

- Source: mobsfscan (`android_logging`)
- What it means: Anyone with the phone connected to a computer can read what the app logs.
- Location: `com/android/insecurebankv2/ChangePassword.java:69, com/android/insecurebankv2/ChangePassword.java:128, com/android/insecurebankv2/DoTransfer.java:159, com/android/insecurebankv2/DoTransfer.java:178, com/android/insecurebankv2/MyBroadCastReceiver.java:31 and 1 more`
- Evidence: `System.out.println("newpassword=" + this.uname);`
- References: M9: Insecure Data Storage · MSTG-STORAGE-3 · CWE-532
- Fix: Remove log lines from release builds.

#### Emulator detection

- Source: apkid (`apkid-anti_vm`)
- Location: `classes.dex`
- Evidence: `Build.MANUFACTURER check, Build.MODEL check, Build.PRODUCT check`
- References: M7: Insufficient Binary Protections · MASVS-RESILIENCE-3

#### Found 7 critical permission(s)

- Source: mobsf (`mobsf-found-critical-permission`)
- What it means: Ensure that these permissions are required by the application.  android.permission.WRITE\_EXTERNAL\_STORAGE (dangerous): read/modify/delete external storage contents - Allows an application to write to external storage.  android.permission.SEND\_SMS (dangerous): send SMS messages - Allows application to send SMS messages. Malicious applications may cost you money by sending messages without your confirmation.  android.permission.USE\_CREDENTIALS (dangerous): use the authentication credentials of an account - Allows an application to request authentication tokens.  android.permission.GET\_ACCOUNTS (dangerous): list accounts - Allows access to the list of accounts in the Accounts Service.  android.permission.READ\_PROFILE (dangerous): read the user's personal profile data - Allows an application to read the user's personal profile data.  android.permission.READ\_CONTACTS (dangerous): read contact data - Allows an application to read all of the contact (address) data stored on your phone. Malicious applications can use this to send your data to other people.  android.permission.ACCESS\_COARSE\_LOCATION (dangerous): coarse (network-based) location - Access coarse location sources, such as the mobile network database, to determine an approximate phone location, where available. Malicious applications can use this to determine approximately where you are.

#### Keyword match: passw(d\|ord)?

- Source: stacoan (`stacoan-keyword`)
- Evidence: `14 matches, importance 10 of 100`

#### No certificate pinning found in the code

- Source: mobsfscan (`android_certificate_pinning`)
- What it means: This app does not use a TLS/SSL certificate or public key pinning in code to detect or prevent MITM attacks in secure communication channel. Please verify if pinning is enabled in \`network\_security\_config.xml\`.
- References: M5: Insecure Communication · MSTG-NETWORK-4 · CWE-295

#### No device integrity check found (SafetyNet or Play Integrity)

- Source: mobsfscan (`android_safetynet_api`)
- What it means: This app does not uses SafetyNet Attestation API that provides cryptographically-signed attestation, assessing the device's integrity. This check helps to ensure that the servers are interacting with the genuine app running on a genuine Android device. 
- References: MSTG-RESILIENCE-1 · CWE-353

#### No protection against tapjacking found

- Source: mobsfscan (`android_detect_tapjacking`)
- What it means: This app does not have capabilities to prevent tapjacking attacks. An attacker can hijack the user's taps and tricks him into performing some critical operations that he did not intend to.
- References: M8: Security Misconfiguration · MSTG-PLATFORM-9 · CWE-200

#### Random looking strings (29)

- Source: secrets, mobsfscan, mobsf (`CHECK_SECRET_SWEEP:high-entropy`)
- What it means: Text with no known format. Some of it may be keys. The extracted data lists every value.
- Location: `classes.dex, com/android/insecurebankv2/ChangePassword.java:45, com/android/insecurebankv2/ChangePassword.java:141`
- Evidence: `+TvL…[redacted], 2RUi…[redacted], 3mNw…[redacted], 3oID…[redacted], 4xZN…[redacted], 6NX7…[redacted], AK+A…[redacted], An1X…[redacted], ByD3…[redacted], EwZM…[redacted], FaKw…[redacted], Fych…[redacted] and 17 more`
- References: MASVS-STORAGE-1 · CWE-798
- Fix: Confirm by hand. If it is real, revoke it and keep it on a server.

#### Screenshots are not blocked

- Source: mobsfscan (`android_prevent_screenshot`)
- What it means: This app does not have capabilities to prevent against Screenshots from Recent Task History/ Now On Tap etc.
- References: M8: Security Misconfiguration · MSTG-STORAGE-9 · CWE-200

## Phases

| Phase | Status | Time | Findings | Version | Notes |
|---|---|---|---|---|---|
| Misconfiguration check | SUCCESS | 0.0s | 7 |  |  |
| Secret scanner | SUCCESS | 0.3s | 25 |  |  |
| Signing check | SUCCESS | 0.0s | 1 |  |  |
| Technology detection | SUCCESS | 0.0s | 0 |  | completed; no findings |
| Apktool | SUCCESS | 5.4s | 0 | 3.0.3 | completed; no findings |
| JADX | SUCCESS | 19.7s | 0 | 1.5.7 | completed; no findings |
| apksigner | SUCCESS | 0.6s | 0 | 0.9 | completed; no findings |
| APKiD | SUCCESS | 1.0s | 1 | 3.2.0 |  |
| radare2 | SKIPPED | 0.0s | 0 |  | the APK has no native libraries |
| Quark-Engine | SUCCESS | 12.8s | 64 | 26.12.1 |  |
| mobsfscan | SUCCESS | 8.5s | 11 | 1.2.0 |  |
| TruffleHog | SUCCESS | 3.6s | 2 | 3.101.0 |  |
| ohmyg0sh | DISABLED | 0.0s | 0 |  | turned off by the user |
| APKHunt | DISABLED | 0.0s | 0 |  | turned off by the user |
| AndroBugs | DISABLED | 0.0s | 0 |  | turned off by the user |
| StaCoAn | SUCCESS | 9.2s | 2 | 0.90 |  |
| Retire.js | SKIPPED | 0.0s | 0 |  | the app contains no JavaScript files |
| ipsw | SKIPPED | 0.0s | 0 |  | supports ios; the target is android |
| rcodesign | SKIPPED | 0.0s | 0 |  | supports ios; the target is android |
| Information extractor | SUCCESS | 3.7s | 3 |  |  |
| Protection check | SUCCESS | 0.1s | 1 |  |  |
| MobSF | SUCCESS | 0.3s | 36 | 4.7.2 |  |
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

## Tool versions

| Tool | Version | License |
|---|---|---|
| Apktool | 3.0.3 |  |
| JADX | 1.5.7 |  |
| apksigner | 0.9 |  |
| APKiD | 3.2.0 |  |
| Quark-Engine | 26.12.1 |  |
| mobsfscan | 1.2.0 |  |
| TruffleHog | 3.101.0 |  |
| StaCoAn | 0.90 |  |
| MobSF | 4.7.2 |  |

## Raw output

Tool output is not redacted. Treat this folder as confidential.

- Apktool: `argus-results/com.android.insecurebankv2-20261226-143728/artifacts/apktool/decoded`
- JADX: `argus-results/com.android.insecurebankv2-20261226-143728/artifacts/jadx/out/sources`
- Quark-Engine: `argus-results/com.android.insecurebankv2-20261226-143728/artifacts/quark/quark.json`
- mobsfscan: `argus-results/com.android.insecurebankv2-20261226-143728/artifacts/mobsfscan/mobsfscan.json`
- TruffleHog: `argus-results/com.android.insecurebankv2-20261226-143728/artifacts/unpacked`
- StaCoAn: `argus-results/com.android.insecurebankv2-20261226-143728/artifacts/stacoan/target_apk/report/start.html`
- Protection check: `argus-results/com.android.insecurebankv2-20261226-143728/artifacts/protections/protections.json`
- MobSF: `argus-results/com.android.insecurebankv2-20261226-143728/artifacts/mobsf/report.json`
