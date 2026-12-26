"""One account, a signed session cookie, and brakes on guessing."""

from __future__ import annotations

import os
import secrets
import threading
import time
from collections import deque
from pathlib import Path

import yaml
from werkzeug.security import check_password_hash, generate_password_hash

MIN_LENGTH = 10
WINDOW, PER_ADDRESS, TOTAL = 300, 8, 40


class Account:
    """The password hash and cookie key, in a file only this user can read."""

    def __init__(self, path: Path):
        self.path = path
        self.first_password: str | None = None
        self.login_token: str | None = None
        self.lock = threading.Lock()
        self.failures: deque[tuple[float, str]] = deque()
        if path.exists():
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            self.hash, self.key = data["password_hash"], data["session_key"]
        else:
            self.first_password = secrets.token_urlsafe(12)
            self.set_password(self.first_password)

    def set_password(self, password: str) -> None:
        """Also changes the cookie key, which signs every browser out."""
        if len(password) < MIN_LENGTH:
            raise ValueError(f"use at least {MIN_LENGTH} characters")
        self.hash, self.key = generate_password_hash(password), secrets.token_hex(32)
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.unlink(missing_ok=True)
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
            yaml.safe_dump({"password_hash": self.hash, "session_key": self.key}, fh)
        os.replace(tmp, self.path)

    def check(self, password: str, address: str) -> bool | None:
        """None means too many wrong attempts lately."""
        with self.lock:
            oldest = time.monotonic() - WINDOW
            while self.failures and self.failures[0][0] < oldest:
                self.failures.popleft()
            if len(self.failures) >= TOTAL or sum(a == address for _t, a in self.failures) >= PER_ADDRESS:
                return None
            # Counted before the slow check, so that parallel guesses do not slip through.
            attempt = (time.monotonic(), address)
            self.failures.append(attempt)
        if not check_password_hash(self.hash, password):
            return False
        with self.lock:
            if attempt in self.failures:
                self.failures.remove(attempt)
        return True

    def new_token(self) -> str:
        """For the sign-in link in the terminal. It works once."""
        self.login_token = secrets.token_urlsafe(24)
        return self.login_token

    def use_token(self, token: str) -> bool:
        with self.lock:
            good = bool(self.login_token) and secrets.compare_digest(token.encode(), self.login_token.encode())
            if good:
                self.login_token = None
            return good
