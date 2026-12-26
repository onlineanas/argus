"""Say what a value found in an app is: its category, who issued it, what it opens and why that matters."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from .model import SEVERITIES

# Reports and the web interface list extracted data in this order.
CATEGORIES = {
    "password": "Passwords",
    "private-key": "Private keys and key files",
    "crypto-key": "Encryption keys",
    "api-key": "API keys",
    "token": "Tokens",
    "pin": "PIN codes",
    "credential-url": "Addresses with credentials",
    "certificate-pin": "Certificate pins",
    "username": "User names and personal names",
    "email": "Email addresses",
    "phone": "Phone numbers",
    "ip": "IP addresses",
    "domain": "Domains",
    "url": "URLs",
    "other": "Unidentified random strings",
}
CONFIDENCE = ("certain", "likely", "guess")


@dataclass
class Item:
    """One value taken from the app."""

    category: str
    value: str
    name: str = ""  # the variable, resource or setting that holds it
    provider: str = ""
    service: str = ""
    confidence: str = "likely"
    why: str = ""
    severity: str = "info"
    interesting: bool = False
    secret: bool = False
    locations: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    ref: str = ""  # the same secret has the same ref in every phase, so redacted copies can still be matched

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Kind:
    category: str
    provider: str
    service: str
    why: str
    severity: str = ""
    confidence: str = "certain"


# Keyed by the rule ids in checks/secrets.py.
KINDS = {
    "aws-access-key": Kind("api-key", "Amazon Web Services", "IAM access key ID",
                           "Half of an AWS credential. With its secret key it signs requests as that account."),
    "aws-secret-key": Kind("api-key", "Amazon Web Services", "IAM secret access key",
                           "Signs requests as the AWS account it belongs to.", confidence="likely"),
    "aws-cognito-pool": Kind("other", "Amazon Web Services", "Cognito identity pool",
                             "Public by design, but a pool that lets guests in can hand out AWS credentials. Check its guest role."),
    "private-key": Kind("private-key", "", "Private key", "Whoever has it can sign or decrypt as its owner."),
    "google-oauth-secret": Kind("token", "Google", "OAuth client secret",
                                "Lets others pose as this app when they ask Google for access."),
    "google-oauth-client": Kind("other", "Google", "OAuth client ID",
                                "Public by design. It shows which Google Cloud project the app uses."),
    "google-oauth-token": Kind("token", "Google", "OAuth access token", "Grants access to a Google account until it expires."),
    "fcm-server-key": Kind("api-key", "Google", "Firebase Cloud Messaging server key (legacy)",
                           "Could send push messages to every user. Google has switched the legacy service off, but the key shows poor handling."),
    "firebase-url": Kind("url", "Google", "Firebase Realtime Database",
                         "Check whether its rules let anyone read or write."),
    "github-token": Kind("token", "GitHub", "Access token", "Opens the repositories its owner can open."),
    "gitlab-token": Kind("token", "GitLab", "Access token", "Opens the projects its owner can open."),
    "slack-token": Kind("token", "Slack", "API token", "Reads or posts in the workspace, depending on its scopes."),
    "slack-webhook": Kind("token", "Slack", "Incoming webhook", "Anyone can post to the channel with it."),
    "discord-webhook": Kind("token", "Discord", "Webhook", "Anyone can post to the channel with it."),
    "stripe-secret-key": Kind("api-key", "Stripe", "Live secret key", "Can charge, refund and read customers."),
    "stripe-publishable-key": Kind("api-key", "Stripe", "Publishable key", "Meant to be in the app. It cannot read or move money."),
    "square-token": Kind("token", "Square", "Access token", "Can reach payments and customers."),
    "braintree-token": Kind("token", "PayPal Braintree", "Production access token", "Can create and read transactions."),
    "razorpay-key": Kind("api-key", "Razorpay", "Live key ID", "Meant to be in the app. Look for the matching secret nearby."),
    "twilio-key": Kind("api-key", "Twilio", "API key SID", "With its secret it can send messages and calls at the owner's cost.", confidence="likely"),
    "sendgrid-key": Kind("api-key", "Twilio SendGrid", "API key", "Can send mail as the owner's domain."),
    "mailgun-key": Kind("api-key", "Mailgun", "API key", "Can send mail as the owner's domain.", confidence="likely"),
    "mailchimp-key": Kind("api-key", "Mailchimp", "API key", "Can read and change mailing lists.", confidence="likely"),
    "openai-key": Kind("api-key", "OpenAI", "API key", "Runs models at the owner's cost."),
    "anthropic-key": Kind("api-key", "Anthropic", "API key", "Runs models at the owner's cost."),
    "huggingface-token": Kind("token", "Hugging Face", "Access token", "Opens the owner's models and data."),
    "azure-storage-key": Kind("api-key", "Microsoft Azure", "Storage account key", "Full control over everything in the storage account."),
    "telegram-token": Kind("token", "Telegram", "Bot token", "Controls the bot and reads what is sent to it."),
    "mapbox-secret": Kind("token", "Mapbox", "Secret access token", "Can change the account's maps and tokens."),
    "mapbox-public": Kind("token", "Mapbox", "Public access token", "Meant to be in the app. Check that it is limited to this app."),
    "npm-token": Kind("token", "npm", "Access token", "May publish packages as its owner."),
    "shopify-token": Kind("token", "Shopify", "Access token", "Reaches the store's data through its API."),
    "digitalocean-token": Kind("token", "DigitalOcean", "Access token", "Controls the owner's servers."),
    "newrelic-key": Kind("api-key", "New Relic", "User API key", "Reads and changes monitoring data."),
    "sentry-dsn": Kind("url", "Sentry", "Error reporting address", "Meant to be in the app. Others could send false reports to it."),
    "jwt": Kind("token", "", "JSON Web Token", "May sign in as whoever it was issued to. Decode it to see for whom and until when."),
    "basic-auth-url": Kind("credential-url", "", "User name and password in an address", "Signs in to the server in the address."),
    "certificate-pin": Kind("certificate-pin", "", "Public key pin", "The app accepts only servers with this key. Public by design."),
}
# Google issues every key in one format, so only the name or the code around a key says what it is for.
GOOGLE = (
    (r"gemini|generativelanguage|generativeai|genai|vertex|palm", "Gemini API", "high",
     "Runs AI models at the owner's cost. Google asks to keep these keys off devices."),
    (r"crash", "Firebase Crashlytics", "info", "Meant to be in the app."),
    (r"youtube", "YouTube Data API", "medium", "Uses up the owner's quota if it is not limited to this app."),
    (r"translat", "Cloud Translation API", "medium", "Billed per use if it is not limited to this app."),
    (r"vision", "Cloud Vision API", "medium", "Billed per use if it is not limited to this app."),
    (r"speech|texttospeech|\btts\b", "Cloud Speech APIs", "medium", "Billed per use if it is not limited to this app."),
    (r"directions|geocod|distancematrix", "Maps web services", "medium",
     "Billed per use. Web service keys cannot be tied to an app, so keep them on a server."),
    (r"places", "Places API", "medium", "Billed per use if it is not limited to this app."),
    (r"android\.geo|maps|\bmap\b|gmsservices", "Google Maps Platform", "medium",
     "Billed per use if it is not limited to this app's package and certificate."),
    (r"recaptcha|safetynet|playintegrity", "Google app integrity services", "low", "Check that it is limited to this app."),
    (r"google_api_key|google-services|googleservice-info|firebase|current_key|\bfcm\b|\bgcm\b|messaging", "Firebase", "low",
     "Meant to be in the app. Security rests on the Firebase rules, so test those, and check which other APIs the key can call."),
)
_GOOGLE_UNKNOWN = Kind("api-key", "Google", "Google Cloud API key, service unknown",
                       "Nothing near the key says what it is for. Check in the Google Cloud console which APIs it can call and whether it is limited to this app.",
                       "medium", "guess")
# Services recognised by the name a value is stored under.
_BY_NAME = {
    "facebook": "Facebook", "fb": "Facebook", "twitter": "X (Twitter)", "mapbox": "Mapbox", "algolia": "Algolia",
    "amplitude": "Amplitude", "mixpanel": "Mixpanel", "appsflyer": "AppsFlyer", "segment": "Segment", "onesignal": "OneSignal",
    "branch": "Branch", "adjust": "Adjust", "intercom": "Intercom", "zendesk": "Zendesk", "pusher": "Pusher", "paypal": "PayPal",
    "stripe": "Stripe", "razorpay": "Razorpay", "twilio": "Twilio", "sendgrid": "SendGrid", "aws": "Amazon Web Services",
    "cognito": "Amazon Web Services", "azure": "Microsoft Azure", "google": "Google", "firebase": "Google", "maps": "Google",
    "github": "GitHub", "slack": "Slack", "dropbox": "Dropbox", "spotify": "Spotify", "linkedin": "LinkedIn", "yelp": "Yelp",
    "foursquare": "Foursquare", "flurry": "Flurry", "bugsnag": "Bugsnag", "sentry": "Sentry", "datadog": "Datadog",
    "newrelic": "New Relic", "instabug": "Instabug", "braze": "Braze", "appcenter": "Microsoft App Center", "openai": "OpenAI",
    "clevertap": "CleverTap", "moengage": "MoEngage", "agora": "Agora", "sinch": "Sinch", "auth0": "Auth0", "okta": "Okta",
    "weather": "a weather service", "openweathermap": "OpenWeather", "tmdb": "The Movie Database", "giphy": "Giphy",
}
WORDS = {
    "password": {"password", "passwd", "passwrd", "pwd", "passphrase", "pass", "passwort", "contrasena"},
    "pin": {"pin", "pincode", "mpin", "passcode", "upin"},
    "username": {"username", "userid", "uname", "loginid", "login", "author", "developer", "firstname", "lastname", "fullname"},
    "phone": {"phone", "tel", "telephone", "mobile", "msisdn", "sms", "fax", "phonenumber", "helpline", "whatsapp"},
    "token": {"token", "bearer", "jwt", "session", "sessionid", "cookie", "oauth"},
    "api-key": {"apikey", "key", "secret", "appkey", "appsecret", "clientsecret", "secretkey", "accesskey", "credential"},
}


def words(name: str) -> list[str]:
    """'userPASSWORD_key' -> user, password, key."""
    return [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", name)]


def category_of(name: str) -> str:
    """What a name promises, or nothing. The first entry of WORDS that fits wins."""
    found = words(name)
    joined = {*found, *(a + b for a, b in zip(found, found[1:], strict=False))}
    return next((category for category, known in WORDS.items() if joined & known), "")


# Endings that mean a rule, a message or the name of a setting rather than the value itself.
_LABEL = {"pattern", "regex", "hint", "label", "error", "prompt", "title", "message", "msg", "format", "field", "tag", "url", "uri", "type", "id",
          "preference", "preferences", "pref", "prefs", "setting", "settings", "heading", "slot", "button", "summary"}


def is_label(name: str) -> bool:
    return bool(_LABEL & set(words(name)))


def is_symbol(value: str) -> bool:
    """Compiled Swift and C++ names, which look random but carry the length of each word: _TtC7DVIA_v2, N5realm, s10Foundation."""
    if re.match(r"_?(TtC|TtP|ZN|ZG)[A-Z]*\d", value):
        return True
    found = 0
    for number in re.finditer(r"(?<!\d)\d{1,2}", value):
        word = value[number.end():number.end() + int(number.group())]
        if len(word) == int(number.group()) and re.fullmatch(r"_?[A-Za-z][a-z]{3,}([A-Z][a-z]*)*", word):
            found += len(word)
    return found >= 10 or found >= 5 and bool(re.match(r"[a-zA-Z]{0,2}\d", value))


def google(name: str, context: str) -> Kind:
    for text, confidence in ((name, "likely"), (context, "guess")):
        for pattern, service, severity, why in GOOGLE:
            if text and re.search(pattern, text, re.I):
                return Kind("api-key", "Google", service, why, severity, confidence)
    return _GOOGLE_UNKNOWN


def describe(value: str, rule: str = "", severity: str = "medium", name: str = "", context: str = "", location: str = "") -> Item:
    """Build the entry for a credential. ``rule`` is what matched it, ``name`` what the app calls it."""
    if rule == "google-api-key":
        kind = google(name, f"{context} {location}")
    elif rule in KINDS:
        kind = KINDS[rule]
    else:
        category = category_of(name) if name else ""
        if category not in ("password", "pin", "token", "api-key"):
            category = "other" if rule == "high-entropy" or not name else "api-key"
        provider = next((p for w in words(name) if (p := _BY_NAME.get(w))), "")
        service = {"password": "Password", "pin": "PIN code", "token": "Token", "api-key": "Key or secret"}.get(category, "Unknown")
        why = {"password": "Anyone who opens the app file can read it.", "pin": "Anyone who opens the app file can read it.",
               "other": "Random looking text with no known format. It may be a key, or harmless data."}.get(
            category, "The name suggests a credential. Find out what it opens.")
        kind = Kind(category, provider, service, why, confidence="guess" if category == "other" or not name else "likely")
    severity = kind.severity or severity
    public = "by design" in kind.why or kind.why.startswith("Meant to be")
    return Item(
        kind.category, value, name, kind.provider, kind.service, kind.confidence, kind.why, severity,
        interesting=not public and kind.category != "other" and SEVERITIES.index(severity) <= 2,
        secret=kind.category not in ("url", "certificate-pin") and rule not in ("google-oauth-client", "aws-cognito-pool"),
        locations=[p for p in location.split(", ") if p])


def _detail(item: Item) -> tuple:
    """How much an entry says, to pick the best of several about one value."""
    return (item.category != "other", -CONFIDENCE.index(item.confidence), bool(item.provider), item.category != "api-key", bool(item.name))


def merge(items: list[Item]) -> list[Item]:
    """One entry per value, with the best explanation and every place and tool that saw it."""
    best: dict[tuple[str, str], Item] = {}
    for item in items:
        key = ("", item.ref) if item.ref else (item.category, item.value.lower() if item.category in ("domain", "email") else item.value)
        kept = best.get(key)
        if kept is None:
            best[key] = Item(**{**item.to_dict(), "locations": list(item.locations), "tools": list(item.tools)})
            continue
        better = _detail(item) > _detail(kept)
        locations = list(dict.fromkeys(kept.locations + item.locations))
        tools = list(dict.fromkeys(kept.tools + item.tools))
        if better:
            kept = best[key] = Item(**item.to_dict())
        kept.name = kept.name or item.name
        kept.locations, kept.tools = locations, tools
    return sorted(best.values(), key=rank)


def rank(item: Item) -> tuple:
    return (list(CATEGORIES).index(item.category) if item.category in CATEGORIES else 99, not item.interesting,
            SEVERITIES.index(item.severity), CONFIDENCE.index(item.confidence), item.value.lower())


def listing(items: list[Item]) -> list[dict[str, Any]]:
    """The categories that have something in them, in order."""
    return [{"id": c, "name": title, "count": n} for c, title in CATEGORIES.items() if (n := sum(i.category == c for i in items))]
