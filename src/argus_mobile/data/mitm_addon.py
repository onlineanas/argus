"""mitmproxy addon: one JSON line per request, without values that could be credentials."""

import json
import os
import re
from urllib.parse import parse_qsl, urlsplit

SENSITIVE = re.compile(r"(?i)pass|pwd|token|secret|api[_-]?key|session|auth|pin$|otp|ssn|card|cvv")


class Recorder:
    def __init__(self):
        self.out = open(os.environ["ARGUS_TRAFFIC"], "a", encoding="utf-8")

    def write(self, **event):
        self.out.write(json.dumps(event) + "\n")
        self.out.flush()

    def request(self, flow):
        request = flow.request
        parts = urlsplit(request.path)
        in_url = [name for name, _ in parse_qsl(parts.query, keep_blank_values=True) if SENSITIVE.search(name)]
        in_body = []
        if request.scheme == "http" and "urlencoded" in request.headers.get("content-type", ""):
            in_body = [name for name in request.urlencoded_form if SENSITIVE.search(name)]
        self.write(kind="request", scheme=request.scheme, host=request.pretty_host, path=parts.path[:200],
                   method=request.method, sensitive_in_url=in_url, sensitive_in_body=in_body,
                   authorization="authorization" in request.headers)

    def response(self, flow):
        for cookie in flow.response.headers.get_all("set-cookie"):
            flags = cookie.lower()
            missing = [flag for flag in ("secure", "httponly") if not re.search(rf";\s*{flag}\b", flags)]
            if missing and SENSITIVE.search(cookie.split("=", 1)[0]):
                self.write(kind="cookie", host=flow.request.pretty_host, name=cookie.split("=", 1)[0], missing=missing)

    def tls_failed_client(self, data):
        self.write(kind="refused", host=data.conn.sni or "?")


addons = [Recorder()]
