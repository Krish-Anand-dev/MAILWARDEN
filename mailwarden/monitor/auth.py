"""Password-based access to one local Mailwarden workspace."""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from http.cookies import CookieError, SimpleCookie

from ..store import Store

COOKIE = "mailwarden_session"
SESSION_SECONDS = 12 * 60 * 60


class OwnerAccess:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.login_token = secrets.token_urlsafe(24)
        self._session = ""
        self._expires = 0.0
        self._next_login = 0.0
        self._lock = threading.Lock()

    def enabled(self) -> bool:
        return self.store.local_owner() is not None

    def authenticated(self, header: str) -> bool:
        jar = SimpleCookie()
        try:
            jar.load(header)
        except CookieError:
            return False
        value = jar.get(COOKIE)
        with self._lock:
            return bool(value and self._session and time.monotonic() < self._expires
                        and secrets.compare_digest(value.value.encode(), self._session.encode()))

    @staticmethod
    def _hash(password: bytes, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)

    def sign_in(self, password: str, *, setup: bool) -> tuple[int, str]:
        if not 1 <= len(password) <= 128 or (setup and len(password) < 12):
            return 400, "Choose a password between 12 and 128 characters."
        try:
            encoded = password.encode("utf-8")
        except UnicodeError:
            return 400, "Enter a valid password."
        with self._lock:
            now = time.monotonic()
            if now < self._next_login:
                return 429, "Wait a moment and try again."
            self._next_login = now + 1.0
            if setup:
                salt = secrets.token_bytes(16)
                if not self.store.create_local_owner(salt, self._hash(encoded, salt)):
                    return 409, "Sign-in is already set up. Reload to sign in."
            else:
                owner = self.store.local_owner()
                if not owner or not secrets.compare_digest(self._hash(encoded, owner[0]), owner[1]):
                    return 401, "Incorrect password."
            self._session = secrets.token_urlsafe(32)
            self._expires = time.monotonic() + SESSION_SECONDS
            return 200, self._session

    def sign_out(self) -> None:
        with self._lock:
            self._session = ""
            self._expires = 0.0


def cookie(value: str) -> str:
    return f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS if value else 0}"
