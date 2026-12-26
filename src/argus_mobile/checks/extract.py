"""Built-in check 5: collect what the app gives away, sort it and say where each value is used.

The secret scanner knows credentials by their format. This check adds values that only their name or
surroundings explain (passwords, PIN codes, encryption keys, user names) and everything that is worth
listing without being secret: addresses, domains, IP addresses, mail addresses and phone numbers.
"""

from __future__ import annotations

import ipaddress
import re
import zipfile
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

from .. import appfiles, archive, axml, identify
from ..identify import Item
from ..model import Finding, PhaseResult, RunConfig, Target
from ..tools.base import Tool
from ..tools.common import is_library, locations
from .secrets import RULES, entropy, iter_files, readable

PER_CATEGORY = 400
SOURCE_LIMIT = 4 << 20
LINE_LIMIT = 4000

_NAMED = re.compile(
    r"""(?x) ([A-Za-z_][\w.\-]{0,80}?) ["']?\s*
    (?: =|:|,|>|==|\.equals(?:IgnoreCase)?\( ) \s*
    (?: new\s+String\( )? "((?:[^"\\\n]|\\.){1,300})" """)
_REVERSED = re.compile(r'"((?:[^"\\\n]|\\.){1,300})"\.equals(?:IgnoreCase)?\((?:this\.)?([A-Za-z_]\w{0,60})')
_LIST = re.compile(r"""^[\w.\-]+["']\s*,\s*"[a-z]+(?:[A-Z][a-z]+)*"$""")  # "password", "userName": a list of names
_DEFAULT = re.compile(r"(?i)(?<![\x20-\x7e])((?:admin|root|password|passw0rd|p@ssw0rd|letmein|welcome|qwerty|secret)[\d]{2,6}[!@#$%]?)(?![\x20-\x7e])")
_NUMBER = re.compile(r"\b([A-Za-z_]\w{0,60})\s*(?:=|==|:)\s*(\d{4,8})\b")
_SETTING = re.compile(r"(?m)^\s*([A-Za-z_][\w.\-]{0,80})\s*[=:]\s*([^\s\"'#;]{4,200})\s*$")
_SETTING_FILES = (".properties", ".env", ".ini", ".cfg", ".conf", ".yml", ".yaml", ".toml", ".xcconfig")
_KEYWORD = re.compile(r"(?i)pass|pwd|\bpin|_pin|pin_?code|user|login|phone|tel|mobile|sms|fax|author|developer|name")

# Only the scheme ignores case: with the whole pattern, "ſ" and "K" past \x7f would shut out s and k too.
_URL = re.compile(r"""\b(?i:https?|wss?|ftps?|mqtts?)://[^\s"'<>\\^`{|}\x00-\x1f\x7f-\uffff]{4,600}""")
_LOGIN_URL = re.compile(r"\b[a-z][a-z0-9+.\-]{1,20}://[^\s/:@'\"<>]{1,64}:[^\s/@'\"<>]{1,64}@([A-Za-z0-9.\-]+)", re.I)
_IP = re.compile(r"(?<![\w.\-])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{2,5})?(?![\w\-]|\.\d)")
_EMAIL = re.compile(r"(?<![\w.%+\-/@])[A-Za-z0-9][\w.%+\-]{0,63}@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62})\.)+[A-Za-z]{2,24}(?![\w@]|\.\w)")
_DOMAIN = re.compile(r"(?<![\w.@/$\-])(?:[a-z0-9](?:[a-z0-9\-]{0,62}[a-z0-9])?\.){1,5}(?:com|net|org|io|app|dev|cloud|co|me|info|biz|ai|gov|edu)"
                     r"(?:\.[a-z]{2})?(?![\w.$(\-/])")
_PHONE = re.compile(r"(?:\b(?:tel|sms|smsto):(\+?[\d(][\d\-(). ]{5,20}\d)|(?<![\w.+=/])(\+[1-9][\d\-(). ]{7,18}\d)(?![\w=/]))")
_PIN = re.compile(r"\bsha(?:256/[A-Za-z0-9+/]{43}=|1/[A-Za-z0-9+/]{27}=)")
_ESCAPED = re.compile(r"\\u[0-9a-fA-F]{4}")
_BUILD_PATH = re.compile(r"(?<![\w.])(?:/Users|/home|C:[\\/]{1,2}Users)[\\/]{1,2}([A-Za-z][\w.\-]{1,30})[\\/]")
# "notification_slot_1_key": what a setting is called, not what it holds.
_SETTING_NAME = re.compile(r"[a-zA-Z]+(?:[_.\-](?:[a-zA-Z]+|\d{1,3}))+")
_HEX_KEY = re.compile(r'"([0-9a-fA-F]{32}|[0-9a-fA-F]{48}|[0-9a-fA-F]{64})"')
_KEY_USE = re.compile(r"SecretKeySpec|IvParameterSpec|PBEKeySpec|CCCrypt|Cipher\.getInstance")
_KEY_FILES = {".p12": "PKCS#12 key store", ".pfx": "PKCS#12 key store", ".jks": "Java key store", ".bks": "Bouncy Castle key store",
              ".keystore": "Java key store", ".p8": "Private key", ".ppk": "PuTTY private key"}

# Lists of other people's addresses that libraries carry, and license texts.
_DATA_FILES = re.compile(r"(?i)public_?suffix|effective_tld|(^|/)(license|notice|copying|authors|third.?party)[^/]*$|/licenses?/|cacert|mime\.types|/verification\.properties$")
# Build accounts and folders that name nobody.
_NOBODY = {"runner", "travis", "jenkins", "builder", "build", "circleci", "ubuntu", "vsts", "root", "shared", "user", "vagrant",
           "distiller", "vscode", "node", "docker", "android-build", "buildbot", "nobody", "public", "username", "appveyor", "ci"}
# Names that documents and certificates carry. They say nothing about the app.
_NOISE = re.compile(
    r"(?i)(?:^|\.)(?:schemas\.android\.com|w3\.org|ns\.adobe\.com|xmlpull\.org|schemas\.xmlsoap\.org|schemas\.microsoft\.com|java\.sun\.com"
    r"|xml\.org|json-schema\.org|crl\.apple\.com|ocsp\.apple\.com|example\.(?:com|org|net)|purl\.org|iptc\.org|openid\.net|xmlns\.com"
    r"|localhost|apache\.org|opensource\.org|creativecommons\.org|gnu\.org|unicode\.org|slf4j\.org|ietf\.org|mozilla\.org)$")
_NOT_TLD = {"png", "jpg", "jpeg", "gif", "webp", "xml", "json", "html", "java", "kt", "class", "js", "css", "so", "dex", "txt", "pdf",
            "svg", "ttf", "md", "swift", "plist", "nib", "properties"}
_TEST_HOST = re.compile(r"(?i)(?:^|[.\-])(?:dev|devel|test|testing|qa|uat|stag(?:e|ing)?|sandbox|preprod|pre-prod|internal|intranet|local|corp|admin|debug)(?:\d*)(?:[.\-]|$)")
_BUCKET = re.compile(r"(?i)s3[.\-][\w\-.]*amazonaws\.com|\.blob\.core\.windows\.net|storage\.googleapis\.com|\.appspot\.com|firebasestorage|digitaloceanspaces")
_PLACEHOLDER = re.compile(r"(?i)example|changeme|placeholder|your[_-]|x{4}|\*{3}|%[sd@]|%\d\$|\$\{|\{\d*\}|^@|^\?|lorem")
_EMPTY = {"null", "none", "true", "false", "undefined", "string", "text", "utf-8", "value", "unknown", "default", "error"}


def _host(url: str) -> str:
    match = re.match(r"[a-z]+://(?:[^/@]*@)?(\[[^\]]+\]|[^/:?#]+)", url, re.I)
    return match.group(1).lower().rstrip(".") if match else ""


def _valid_host(host: str) -> bool:
    return bool(re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_\-]*[a-z0-9_])?\.)+[a-z][a-z0-9\-]{1,23}|localhost", host))


def _private(text: str) -> bool:
    try:
        return ipaddress.ip_address(text.partition(":")[0]).is_private
    except ValueError:
        return False


def named(name: str, value: str, where: str, quoted: bool = True) -> Item | None:
    """A password, PIN, user name or phone number, going by what the app calls it."""
    name = name.rpartition(".")[2]
    category = "" if identify.is_label(name) else identify.category_of(name)
    value = value.strip()
    if category not in ("password", "pin", "username", "phone") or not value or value.lower() in _EMPTY or _PLACEHOLDER.search(value):
        return None
    digits = re.sub(r"\D", "", value)
    if category == "phone":
        if not 7 <= len(digits) <= 15 or not re.fullmatch(r"\+?[\d\-(). ]+", value):
            return None
        return Item("phone", value, name, confidence="likely", locations=[where])
    if category == "pin":
        return Item("pin", value, name, "", "PIN code", "likely", "Anyone who opens the app file can read it.", "high", True, True,
                    [where]) if re.fullmatch(r"\d{4,8}", value) else None
    if category == "username":
        tail = [w for w in identify.words(name) if not w.isdigit()][-2:]
        if not {tail[-1], "".join(tail)} & identify.WORDS["username"]:
            return None  # "login_request_source" is about a login, not a login name
        if tail[-1] in ("author", "developer", "name", "fullname") and re.fullmatch(r"[A-Z][\w'\-]+(?: [A-Z][\w.'\-]*){1,3}", value):
            return Item("username", value, name, why="Someone who worked on the app or one of its libraries.", locations=[where])
    if re.search(r"\s", value) or not 3 <= len(value) <= 80 or value.endswith((":", "=", "/", ".")) or re.match(r"[a-z]+://", value):
        return None
    # "user_password" is the name of a setting or a screen text, not a password.
    if identify.category_of(value) and not re.search(r"[\d!@#$%^&*]", value):
        return None
    if re.fullmatch(r"[\w]+(?:\.[\w]+){2,}", value) or re.fullmatch(r"[A-Z_]+", value):
        return None
    if category == "password":
        plain = value.isalpha() and value.islower()
        return Item("password", value, name, "", "Password", "guess" if plain else "likely", "Anyone who opens the app file can read it.",
                    "medium" if plain else "high", not plain, True, [where])
    if value.isdigit() or re.fullmatch(r"[a-z]+(?:[A-Z][a-z]+)+|[a-z]+(?:_[a-z]+)+", value):
        return None
    return Item("username", value, name, confidence="guess", why="A name an attacker would try first when guessing passwords.", locations=[where])


def special(item: Item) -> Item:
    """A user name the code compares with is often an account that gets different treatment."""
    if item.category == "username":
        item.confidence, item.interesting, item.severity = "likely", True, "medium"
        item.why = "The code treats this name differently from others. It may be a leftover test or back door account."
    return item


def default_passwords(text: str, where) -> Iterator[Item]:
    """Whole texts such as "admin123" in compiled code, where nothing says what they are for."""
    for match in _DEFAULT.finditer(text):
        yield Item("password", match.group(1), "", "", "Text that looks like a default password", "guess",
                   "Nothing in the app names it, so try it by hand at a sign-in screen.", "medium", True, True, [where(match.start())])


def pairs(text: str) -> Iterator[tuple[str, str, int, str]]:
    """Names with the quoted text that belongs to them."""
    for match in _NAMED.finditer(text):
        if not _LIST.match(match.group(0)):
            yield match.group(1), match.group(2), match.start(), match.group(0)


def addresses(text: str, where, binary: bool = False, whole: bool = False) -> Iterator[Item]:
    """Everything recognisable by its shape alone. ``where`` turns an offset into a place.

    ``whole`` is for lists with one text on each line: an IP address or domain must then fill its line.
    """
    text = _ESCAPED.sub("      ", text)

    def alone(match: re.Match[str]) -> bool:
        return not whole or text[match.start() - 1 : match.start()] in ("", "\n") and text[match.end() : match.end() + 1] in ("", "\n")

    for match in _LOGIN_URL.finditer(text):
        host = match.group(1).lower()
        if _valid_host(host) and not _NOISE.search(host):
            yield Item("domain", host, confidence="certain", why="The app has a user name and password for it.", interesting=True, severity="low",
                       locations=[where(match.start())])
    # What comes before the @ in such an address is a password, not a mail account.
    text = _LOGIN_URL.sub(lambda m: " " * len(m.group(0)), text)
    for match in _URL.finditer(text):
        url = match.group(0).rstrip(".,;:!)]*'")
        host = _host(url)
        ip = _IP.fullmatch(host)
        if not (ip or _valid_host(host)) or _NOISE.search(host) or re.match(r"[^/]+//[^/]*:[^/]*@", url) or _PLACEHOLDER.search(host):
            continue
        if url.startswith(("http://www.apple.com/DTDs", "http://www.apple.com/appleca", "https://www.apple.com/appleca")):
            continue
        plain = url.lower().startswith(("http://", "ws://", "ftp://", "mqtt://")) and not (ip and _private(host))
        test, bucket = bool(_TEST_HOST.search(host)) or _private(host), bool(_BUCKET.search(host))
        why = ("Cloud storage. Check whether outsiders can list or read it." if bucket else
               "A test or internal system. These are often less protected." if test else
               "Not encrypted. Others on the network can read and change it." if plain else "")
        place = where(match.start())
        yield Item("url", url, confidence="certain", why=why, severity="low" if plain or test else "info", interesting=bucket or test,
                   locations=[place])
        yield Item("ip" if ip else "domain", host, confidence="certain", why="A test or internal system." if test else "",
                   severity="low" if test else "info", interesting=test, locations=[place])
    for match in _EMAIL.finditer(text):
        mail = match.group(0)
        domain = mail.rpartition("@")[2].lower()
        if domain.rpartition(".")[2] in _NOT_TLD or _NOISE.search(domain) or _PLACEHOLDER.search(mail) or len(domain) < 5:
            continue
        yield Item("email", mail, confidence="certain", why="Can be used for phishing or to find accounts.", locations=[where(match.start())])
    for match in _PIN.finditer(text):
        found = identify.describe(match.group(0), "certificate-pin", "info")
        found.locations = [where(match.start())]
        yield found
    for match in _BUILD_PATH.finditer(text):
        if match.group(1).lower() not in _NOBODY:
            yield Item("username", match.group(1), "folder on the build computer", confidence="likely",
                       why="Account name of whoever built the app or one of its libraries.", locations=[where(match.start())])
    for match in _PHONE.finditer(text):
        number = (match.group(1) or match.group(2)).strip()
        if 8 <= len(re.sub(r"\D", "", number)) <= 15 and not re.fullmatch(r"\+?0*1?2?3?4?5?6?7?8?9?0?", number):
            yield Item("phone", number, confidence="certain" if match.group(1) else "guess", locations=[where(match.start())])
    if binary:
        return  # version numbers and random bytes look just like these
    for match in _IP.finditer(text):
        if not alone(match):
            continue
        ip = match.group(0)
        first = ip.split(".")[0]
        before = text[max(0, match.start() - 24) : match.start()]
        # 1.x, 2.x and 0.x are nearly always certificate object numbers or versions.
        if "://" in before[-10:] or ip.startswith(("0.", "127.", "255.")) or re.search(r"(?i)version|/$", before):
            continue
        private = _private(ip)
        if first in ("1", "2") and not private and not re.search(r"(?i)host|addr|server|ip|dns", before):
            continue
        yield Item("ip", ip, confidence="likely" if private or ":" in ip else "guess", severity="low" if private else "info", interesting=private,
                   why="An address inside someone's network." if private else "May also be a version number.", locations=[where(match.start())])
    for match in _DOMAIN.finditer(text):
        if not alone(match):
            continue
        host = match.group(0)
        labels = host.split(".")
        if labels[0] in ("com", "org", "net", "io", "android", "java", "javax", "kotlin", "me", "co", "app", "dev", "www", "ai", "info") and (
                labels[0] != "www") or _NOISE.search(host) or len(labels[-2]) < 2 or "@" in text[max(0, match.start() - 1) : match.start()]:
            continue
        test = bool(_TEST_HOST.search(host))
        yield Item("domain", host, confidence="likely", interesting=test, severity="low" if test else "info",
                   why="A test or internal system." if test else "", locations=[where(match.start())])


class Extract(Tool):
    id = "extract"
    name = "Information extractor"
    platforms = ("android", "ios", "file")
    tier = "builtin"
    license = "MIT"
    summary = "Passwords, PIN codes, encryption keys, names, mail addresses, phone numbers, domains, IPs and URLs, sorted"
    timeout = 300

    def run(self, target: Target, config: RunConfig, timeout: int) -> PhaseResult:
        items: list[Item] = []
        notes: list[str] = []
        source = config.artifacts.get("jadx_sources")
        source = Path(source) if source and Path(source).is_dir() else None
        self.binary_files(target, notes, items, source is None)
        if target.platform == "android":
            self.resources(target, items)
        if source:
            self.source(source, items, list(config.options.get("_secrets", {})))
        items = self.cap(identify.merge(items), notes)
        result = self.result(findings=self.findings(items))
        result.extracted = [i.to_dict() for i in items]
        if notes:
            result.facts["Extraction limits"] = "; ".join(notes[:5])
        return result

    # -- where values come from -------------------------------------------------------------------

    def binary_files(self, target: Target, notes: list[str], items: list[Item], dex: bool) -> None:
        """Every file in the archive. Code is read from here only when there is no decompiled source."""
        for name, data in iter_files(target, notes):
            suffix = Path(name).suffix.lower()
            if suffix in _KEY_FILES:
                items.append(Item("private-key", name, "file in the app", "", _KEY_FILES[suffix], "certain",
                                  "Its password is usually in the code. Try the passwords listed in this report.", "medium", True, False, [name]))
            if name.endswith(".dex") and not dex or name == "resources.arsc" and target.platform == "android":
                continue
            raw, lines = readable(name, data)
            text = raw.decode("utf-8", "replace") if lines or b"\0" not in raw[:4096] else raw.decode("latin-1")
            binary = b"\0" in raw[:4096]

            def where(at: int, name=name, text=text, lines=lines) -> str:
                return f"{name}:{text.count(chr(10), 0, at) + 1}" if lines else name

            if _DATA_FILES.search(name):
                continue
            items += addresses(text, where, binary, name.endswith(".dex"))
            if binary or name.endswith(".dex"):
                items += default_passwords(text, where)
            if binary or name.endswith(".dex") or is_library(name):
                continue
            found = [(key, value, at) for key, value, at, _all in pairs(text)] if len(text) < SOURCE_LIMIT else []
            if suffix in _SETTING_FILES:
                found += [(m.group(1), m.group(2), m.start()) for m in _SETTING.finditer(text)]
            for key, value, at in found:
                if _KEYWORD.search(key) and (item := named(key, value, where(at))):
                    items.append(item)
                elif identify.category_of(key) in ("api-key", "token"):
                    items += self.keys(value, key, name, where(at))

    def resources(self, target: Target, items: list[Item]) -> None:
        """String resources and manifest settings, which carry names that say what a key is for."""
        named_values: list[tuple[str, str, str]] = []
        with zipfile.ZipFile(target.path) as zf:
            if table := appfiles.table(zf):
                named_values += [(n[7:], table.text(i), f"resources.arsc: {n}") for i, n in table.names().items() if n.startswith("string/")]
            try:
                root = archive.manifest(zf)
            except (axml.AxmlError, KeyError):
                root = None
            for element in root.iter("meta-data") if root is not None else ():
                value = element.get(axml.ANDROID + "value", "")
                if value and not value.startswith("@"):
                    named_values.append((element.get(axml.ANDROID + "name", ""), value, "AndroidManifest.xml: meta-data"))
        for name, value, place in named_values:
            items += addresses(value, lambda _at, place=place: place)
            items += self.keys(value, name, "", place)
            if found := named(name, value, place):
                # Labels and hints fill the resources, so a password needs to look like one.
                if found.category != "password" or re.search(r"[\d\W]", value):
                    items.append(found)

    @staticmethod
    def keys(text: str, name: str, context: str, place: str) -> Iterator[Item]:
        for rule in RULES:
            if rule.id not in ("generic-credential", "basic-auth-url") and (match := rule.pattern.search(text.encode())):
                yield identify.describe(match.group(match.lastindex or 0).decode("utf-8", "replace"), rule.id, rule.severity, name, context, place)
                return
        category = "" if identify.is_label(name) else identify.category_of(name)
        # Sixteen or more characters without spaces, mixed enough to be a key rather than a label.
        if category in ("api-key", "token") and re.fullmatch(r"[\w\-+/=.:]{16,200}", text) and entropy(text.encode()) >= 3.0 \
                and re.search(r"\d", text) and not _PLACEHOLDER.search(text) and "://" not in text \
                and not _SETTING_NAME.fullmatch(text):
            yield identify.describe(text, "", "medium", name, context, place)

    def source(self, root: Path, items: list[Item], known: list[str]) -> None:
        """Decompiled Java: exact places, and names for values that were found elsewhere without one."""
        wanted = re.compile("|".join(map(re.escape, sorted(known, key=len, reverse=True)[:800]))) if known else None
        for path in root.rglob("*.java"):
            try:
                if path.stat().st_size > SOURCE_LIMIT:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            name = str(path.relative_to(root))
            library = is_library(name)

            def where(at: int, name=name, text=text) -> str:
                return f"{name}:{text.count(chr(10), 0, at) + 1}"

            found = list(addresses(text, where))
            if library:  # listed, but not worth pointing out
                for item in found:
                    item.interesting, item.severity = False, "info"
            items += found
            if wanted:
                for match in wanted.finditer(text):
                    line = text[text.rfind("\n", 0, match.start()) + 1 : match.start()][-LINE_LIMIT:]
                    label = re.search(r"""([A-Za-z_]\w*)["']?\s*(?:=|,|\()\s*"[^"]*$""", line)
                    around = text[max(0, match.start() - 400) : match.end() + 400]
                    items += self.keys(match.group(0), label.group(1) if label else "", f"{around} {name}", where(match.start()))
            if library:
                continue
            for key, value, at, whole in pairs(text):
                if _KEYWORD.search(key) and (item := named(key, value, where(at))):
                    items.append(special(item) if ".equals" in whole else item)
            for match in _REVERSED.finditer(text):
                if _KEYWORD.search(match.group(2)) and (item := named(match.group(2), match.group(1), where(match.start()))):
                    items.append(special(item))
            for match in _NUMBER.finditer(text):
                if identify.category_of(match.group(1)) == "pin" and (item := named(match.group(1), match.group(2), where(match.start()))):
                    items.append(item)
            if _KEY_USE.search(text):
                for match in _NAMED.finditer(text):
                    label, value = match.group(1).rpartition(".")[2], match.group(2)
                    if set(identify.words(label)) & {"key", "iv", "salt", "aes", "des"} and len(value) >= 8 and not _PLACEHOLDER.search(value) \
                            and not any(r.id != "generic-credential" and r.pattern.search(value.encode()) for r in RULES) \
                            and (len(value) in (16, 24, 32) or re.search(r"[\d ]", value)):
                        items.append(Item("crypto-key", value, label, "", "Encryption key, salt or start value", "likely",
                                          "Anyone who opens the app can decrypt what this protects.", "high", True, True, [where(match.start())]))
            encodes = bool(_KEY_USE.search(text)) or "Base64" in text
            for match in _HEX_KEY.finditer(text) if not name.endswith("_Impl.java") else ():  # Room's own checksums
                if len(set(match.group(1).lower())) > 6:
                    size = len(match.group(1)) * 4
                    items.append(Item("crypto-key", match.group(1), "", "", f"{size}-bit value in hexadecimal", "guess",
                                      "This long and in this form it is usually an encryption key or a hash to compare with.",
                                      "medium" if encodes else "low", encodes, True, [where(match.start())]))

    @staticmethod
    def cap(items: list[Item], notes: list[str]) -> list[Item]:
        kept, count = [], Counter()
        for item in items:
            count[item.category] += 1
            if count[item.category] <= PER_CATEGORY:
                item.locations = item.locations[:10]
                kept.append(item)
        notes += [f"{n - PER_CATEGORY} more {identify.CATEGORIES[c].lower()} were left out" for c, n in count.items() if n > PER_CATEGORY]
        return kept

    # -- what is worth a finding ------------------------------------------------------------------

    @staticmethod
    def findings(items: list[Item]) -> list[Finding]:
        out = []
        titles = {"password": ("Hardcoded password", "Check it on the server and never in the app."),
                  "pin": ("Hardcoded PIN code", "Check it on the server and never in the app."),
                  "crypto-key": ("Hardcoded encryption key", "Create keys on the device in the Android Keystore or the iOS Keychain.")}
        for item in items:
            if item.category in titles:
                title, fix = titles[item.category]
                out.append(Finding(f"CHECK_EXTRACT:{item.category}", f"{title} (candidate)", item.severity, evidence=item.value, secret=True,
                                   category=item.category,
                                   description=f"{item.service}{f' stored as {item.name}' if item.name else ''}. {item.why}",
                                   location=locations(item.locations), masvs="MASVS-CRYPTO-2" if item.category == "crypto-key" else "MASVS-STORAGE-1",
                                   cwe="CWE-321" if item.category == "crypto-key" else "CWE-798", recommendation=fix))
            elif item.category == "username" and item.interesting:
                out.append(Finding("CHECK_EXTRACT:special-user", f"The code treats one user name differently: {item.value}", "medium",
                                   evidence=item.value, description=item.why, location=locations(item.locations), category="username",
                                   masvs="MASVS-AUTH-1", cwe="CWE-489", owasp="M3", interesting=True,
                                   recommendation="Remove test accounts and special cases from release builds."))
            elif item.category == "private-key" and not item.secret:
                out.append(Finding("CHECK_EXTRACT:key-file", f"Key file inside the app: {item.service}", item.severity, evidence=item.value,
                                   description=item.why, location=item.value, masvs="MASVS-STORAGE-1", cwe="CWE-321",
                                   recommendation="Ship public certificates only, and keep private keys on the server."))
        internal = [i for i in items if i.category in ("domain", "ip") and i.interesting]
        if internal:
            out.append(Finding("CHECK_EXTRACT:internal-hosts", "Test or internal systems are named in the app", "low",
                               evidence=locations((i.value for i in internal), 15), location=locations(p for i in internal for p in i.locations[:1]),
                               masvs="MASVS-CODE-2", cwe="CWE-200", recommendation="Leave addresses of test systems out of release builds."))
        return out
