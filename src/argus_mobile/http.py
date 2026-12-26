"""A small HTTP client for the services Argus talks to. Standard library only."""

from __future__ import annotations

import ipaddress
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .model import ToolError
from .proc import Deadline

MAX_REPLY = 200 << 20
CHUNK = 1 << 20


def is_local(url: str) -> bool:
    host = urllib.parse.urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would hand the API key to whichever host it names."""

    def redirect_request(self, *_args, **_kwargs):
        return None


def _multipart(name: str, path: Path, filename: str) -> tuple[Iterator[bytes], int, str]:
    boundary = secrets.token_hex(16)
    head = (f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n").encode()
    tail = f"\r\n--{boundary}--\r\n".encode()

    def body() -> Iterator[bytes]:
        yield head
        with path.open("rb") as fh:
            while chunk := fh.read(CHUNK):
                yield chunk
        yield tail

    return body(), len(head) + path.stat().st_size + len(tail), f"multipart/form-data; boundary={boundary}"


class Service:
    """One remote API: a base URL, a key header, and the time the phase has left."""

    def __init__(self, name: str, base: str, headers: dict[str, str], timeout: float):
        self.name, self.base, self.headers = name, base.rstrip("/"), headers
        self.deadline = Deadline(timeout)

    def call(self, method: str, path: str, *, form: dict[str, str] | None = None, body: Any = None,
             upload: tuple[str, Path, str] | None = None, missing_ok: bool = False) -> Any:
        """Return the decoded JSON reply, or None for a 404 when ``missing_ok``."""
        url = path if path.startswith("https://") else self.base + path
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            raise ToolError(f"{self.name}: {self.base} is not an http or https address")
        headers = {"User-Agent": "argus-mobile", "Accept": "application/json", **self.headers}
        data: Any = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
        elif body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        elif upload is not None:
            data, size, headers["Content-Type"] = _multipart(*upload)
            headers["Content-Length"] = str(size)
        handlers: list[Any] = [_NoRedirect()]
        if is_local(url):
            handlers.append(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.build_opener(*handlers).open(request, timeout=self.deadline.left) as reply:
                raw = reply.read(MAX_REPLY + 1)
        except urllib.error.HTTPError as exc:
            if exc.code == 404 and missing_ok:
                return None
            raise ToolError(self.explain(exc)) from exc
        except TimeoutError:
            _ = self.deadline.left  # raises when the phase, not just this request, is out of time
            raise ToolError(f"{self.name} did not answer in time") from None
        except (urllib.error.URLError, OSError) as exc:
            raise ToolError(f"{self.name} cannot be reached: {getattr(exc, 'reason', exc)}") from exc
        if len(raw) > MAX_REPLY:
            raise ToolError(f"{self.name} sent an unreasonably large reply")
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise ToolError(f"{self.name} sent a reply that is not JSON") from exc

    def explain(self, exc: urllib.error.HTTPError) -> str:
        if exc.code in (401, 403):
            return f"{self.name} rejected the API key (HTTP {exc.code})"
        if exc.code == 429:
            return f"{self.name} says the request quota is used up (HTTP 429); try again later"
        if 300 <= exc.code < 400:
            return f"{self.name} answered with a redirect, which is not followed; check its address"
        return f"{self.name} answered HTTP {exc.code}"
