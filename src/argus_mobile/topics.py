"""Recognise the same problem in the words of different tools, so that a report states it once."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .model import Finding


@dataclass(frozen=True)
class Topic:
    id: str
    title: str
    pattern: re.Pattern[str]  # matched against "tool id title"
    cwe: str
    masvs: str
    impact: str
    fix: str


def _topic(id_: str, title: str, pattern: str, cwe: str, masvs: str, impact: str, fix: str) -> Topic:
    return Topic(id_, title, re.compile(pattern, re.I), cwe, masvs, impact, fix)


TOPICS = (
    _topic("debuggable", "The app can be debugged", r"CHECK_DEBUGGABLE|CHECK_GET_TASK_ALLOW|ios-get-task-allow|get-task-allow|androbugs-DEBUGGABLE\b|MANIFEST_DEBUGGABLE|debug-enabled-for-app",
           "CWE-489", "MASVS-RESILIENCE-4", "Anyone with the phone in hand can attach a debugger, run code as the app and read its data.",
           'Build a release version: no android:debuggable="true" on Android, no get-task-allow on iOS.'),
    _topic("backup", "App data can be copied through a backup", r"CHECK_ALLOW_BACKUP|androbugs-ALLOW_BACKUP|ALLOW_?BACKUP|data-can-be-backed-up",
           "CWE-530", "MASVS-STORAGE-2", "Someone with access to the unlocked phone, or to its backups, can read the app's private files.",
           'Set android:allowBackup="false", or list what may be backed up in data extraction rules.'),
    _topic("cleartext", "Unencrypted traffic is allowed", r"CHECK_CLEARTEXT|clear-?text-traffic|usesCleartextTraffic|SSL_URLS_NOT_IN_HTTPS",
           "CWE-319", "MASVS-NETWORK-1", "Others on the same network can read and change what the app sends over HTTP.",
           "Use HTTPS everywhere and turn cleartext traffic off in the network security configuration."),
    _topic("ats", "App Transport Security is turned off", r"CHECK_ATS$|CHECK_ATS |AllowsArbitraryLoads is allowed|NSAllowsArbitraryLoads\b",
           "CWE-319", "MASVS-NETWORK-1", "iOS no longer insists on HTTPS, so others on the network may read and change the traffic.",
           "Remove NSAllowsArbitraryLoads, and name single exceptions where they cannot be avoided."),
    _topic("uiwebview", "Uses the outdated UIWebView", r"ui-?webview", "CWE-477", "MASVS-PLATFORM-2",
           "It cannot turn JavaScript off and no longer gets security updates.", "Use WKWebView."),
    _topic("old-android", "The app installs on outdated Android versions", r"CHECK_MIN_SDK|vulnerable-unpatched|MIN_?SDK",
           "CWE-1395", "MASVS-CODE-1", "Those versions no longer get security updates, so known holes in the system stay open.",
           "Raise minSdkVersion to a version that is still maintained."),
    _topic("v1-signature", "Only the old signature scheme is used (Janus)", r"CHECK_SIGNING_V1_ONLY|janus",
           "CWE-347", "MASVS-RESILIENCE-2", "On Android 5.0 to 8.0 code can be added to the app without breaking its signature.",
           "Sign with scheme v2 or newer."),
    _topic("exported-activity", "Screens open to other apps", r"CHECK_EXPORTED.*activit|EXPORTED_ACTIVITY|mobsf-activity-is-not-protected",
           "CWE-926", "MASVS-PLATFORM-1", "Other apps can open these screens directly, which may skip the sign-in.",
           'Set android:exported="false" or require a permission.'),
    _topic("exported-provider", "Content providers open to other apps",
           r"CHECK_EXPORTED.*provider|PROVIDER_EXPLICIT_EXPORTED|EXPORTED_CONTENT_PROVIDER|content-provider-is-not-protected",
           "CWE-926", "MASVS-PLATFORM-1", "Other apps can read or change the data behind these providers.",
           'Set android:exported="false" or require a permission.'),
    _topic("exported-service", "Services or receivers open to other apps",
           r"CHECK_EXPORTED.*(service|receiver)|EXPORTED_SERVICE|(service|receiver)-is-not-protected|androbugs-PERMISSION_EXPORTED",
           "CWE-926", "MASVS-PLATFORM-1", "Other apps can start these components and make the app act for them.",
           'Set android:exported="false" or require a permission.'),
    _topic("strandhogg", "Another app can cover this app's screens (StrandHogg)", r"strandhogg|task_?hijack|taskAffinity", "CWE-1021", "MASVS-PLATFORM-3",
           "A malicious app can put a fake sign-in screen in front of the real one on older Android versions.",
           "Raise minSdkVersion to 29 or higher, and set an empty taskAffinity."),
    _topic("world-files", "Files that every app can read or write", r"MODE_WORLD|world_?(readable|writeable|writable)", "CWE-732", "MASVS-STORAGE-1",
           "Any other app on an old Android version can read or change these files.", "Open files with MODE_PRIVATE."),
    _topic("webview-rce", "JavaScript bridge in a WebView", r"WEBVIEW_RCE|addJavascriptInterface|webview_javascript_interface|javascript_interface",
           "CWE-749", "MASVS-PLATFORM-2", "A page shown in the app may be able to call into the app's code.",
           "Remove the bridge, or load only trusted HTTPS pages in that WebView."),
    _topic("webview-js", "JavaScript is on in a WebView", r"WEBVIEW_JS_ENABLED|setJavaScriptEnabled|webview_javascript_enabled", "CWE-79", "MASVS-PLATFORM-2",
           "If the page takes in outside content, that content can run scripts.", "Turn JavaScript off unless the page needs it."),
    _topic("webview-files", "A WebView can open local files", r"WEBVIEW_ALLOW_FILE|webview_.*file|setAllowFileAccess", "CWE-200", "MASVS-PLATFORM-2",
           "A hostile page may read the app's files.", "Call setAllowFileAccess(false)."),
    _topic("webview-tls", "A WebView accepts broken certificates", r"onReceivedSslError|webview_ignore_ssl|WEBVIEW_SSL", "CWE-295", "MASVS-NETWORK-1",
           "Someone on the network can pose as the server.", "Cancel the connection when the certificate is not valid."),
    _topic("tls-validation", "Certificate or host name checks are weakened",
           r"accept_self_signed|trust_?all|insecure_?ssl|ssl_?(cn|validat)|HOSTNAME_?VERIF|ALLOW_ALL_HOSTNAME|default_http_client_tls|X509|SSL_CN",
           "CWE-295", "MASVS-NETWORK-1", "Someone on the network can pose as the server and read or change the traffic.",
           "Remove custom trust managers and host name verifiers and use the system's checks."),
    _topic("cbc", "Encryption without protection against changes (CBC)", r"cbc_padding|padding.oracle", "CWE-649", "MASVS-CRYPTO-1",
           "Someone who can change the encrypted data may learn what it says.", "Use AES in GCM mode."),
    _topic("ecb", "Encryption that shows patterns (ECB)", r"\becb\b|_ecb|ecb_", "CWE-327", "MASVS-CRYPTO-1",
           "Equal blocks of data look equal after encryption.", "Use AES in GCM mode with a fresh nonce."),
    _topic("weak-hash", "Outdated hash function", r"weak_?hash|\bmd5\b|_md5|sha1_?hash|_sha1\b", "CWE-328", "MASVS-CRYPTO-1",
           "MD5 and SHA-1 can be forged, and passwords hashed with them are found quickly.", "Use SHA-256, or Argon2 or bcrypt for passwords."),
    _topic("insecure-random", "Predictable random numbers", r"insecure_?random|java_insecure_random|util\.Random|weak_?random", "CWE-330", "MASVS-CRYPTO-1",
           "Tokens or keys made with java.util.Random can be guessed.", "Use SecureRandom."),
    _topic("sql", "SQL built from text", r"sqlite_injection|sql_injection|rawQuery|raw_?query", "CWE-89", "MASVS-CODE-4",
           "Input from outside can change what the query does.", "Use query parameters."),
    _topic("logs", "Data written to the system log", r"android_logging|logging|sensitive data in system logs|MSTG-STORAGE-3", "CWE-532", "MASVS-STORAGE-2",
           "Anyone with the phone connected to a computer can read what the app logs.", "Remove log lines from release builds."),
    _topic("external-storage", "Data on shared storage", r"EXTERNAL_STORAGE|external_?storage|sdcard", "CWE-276", "MASVS-STORAGE-1",
           "Other apps may read or replace files there.", "Keep files in the app's private folder."),
    _topic("dynamic-code", "Code loaded while the app runs", r"DYNAMIC_CODE|dex_?class_?loader|dynamic_?load", "CWE-494", "MASVS-CODE-4",
           "Whoever can change the loaded file controls the app.", "Ship all code in the app."),
    _topic("trackers", "Privacy trackers", r"privacy-trackers|tracker", "CWE-359", "MASVS-PRIVACY-1",
           "Libraries in the app send usage data to other companies.", "Remove trackers that are not needed and name the rest in the privacy policy."),
    _topic("clipboard", "Data copied to the clipboard", r"clipboard", "CWE-200", "MASVS-PLATFORM-3",
           "Other apps may read what is copied.", "Keep sensitive fields out of the clipboard."),
    _topic("android-id", "Reads a lasting device ID", r"ANDROID_ID", "CWE-359", "MASVS-PRIVACY-2",
           "The ID can be used to follow a person between uses.", "Use an ID that belongs to the app and can be reset."),
    _topic("sms", "Sends or reads text messages", r"SENSITIVE_SMS|send_?sms", "CWE-359", "MASVS-PRIVACY-1",
           "Messages can cost money or carry codes.", "Use the system's message screen, or the SMS Retriever for codes."),
)


def find(finding: Finding) -> Topic | None:
    if finding.secret or finding.id.startswith(("quark-", "stacoan-", "ohmyg0sh-", "trufflehog-")):
        return None  # matches on words and behaviour, not statements about a problem
    text = f"{finding.id} {finding.title}"
    return next((t for t in TOPICS if t.pattern.search(text)), None)
