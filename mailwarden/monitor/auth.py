"""Email and password access to one local Mailwarden workspace."""

from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from http.cookies import CookieError, SimpleCookie

from ..store import Store

COOKIE = "mailwarden_session"
SESSION_SECONDS = 12 * 60 * 60
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


class OwnerAccess:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.login_token = secrets.token_urlsafe(24)
        self._session = ""
        self._expires = 0.0
        self._next_login = 0.0
        self._lock = threading.Lock()

    def mode(self) -> str:
        if self.store.account():
            return "login"
        return "upgrade" if self.store.local_owner() else "register"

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

    def sign_in(self, email: str, password: str, *, register: bool) -> tuple[int, str]:
        email = email.strip().casefold()
        if len(email) > 254 or not email.isascii() or not _EMAIL.fullmatch(email):
            return 400, "Enter a valid email address."
        if not 1 <= len(password) <= 128:
            return 400, "Enter a password up to 128 characters."
        try:
            encoded = password.encode("utf-8")
        except UnicodeError:
            return 400, "Enter a valid password."
        with self._lock:
            now = time.monotonic()
            if now < self._next_login:
                return 429, "Wait a moment and try again."
            self._next_login = now + 1.0
            account = self.store.account()
            if register:
                if account:
                    return 409, "An account already exists for this workspace. Sign in to continue."
                legacy = self.store.local_owner()
                if legacy:
                    salt, digest = legacy
                    if not secrets.compare_digest(self._hash(encoded, salt), digest):
                        return 401, "Enter the existing workspace password to finish registration."
                else:
                    if len(password) < 12:
                        return 400, "Choose a password between 12 and 128 characters."
                    salt = secrets.token_bytes(16)
                    digest = self._hash(encoded, salt)
                if not self.store.register_account(email, salt, digest):
                    return 409, "An account already exists for this workspace. Sign in to continue."
            else:
                if not account:
                    return 401, "Incorrect email or password."
                saved_email, salt, digest = account
                matches = secrets.compare_digest(self._hash(encoded, salt), digest)
                if email != saved_email or not matches:
                    return 401, "Incorrect email or password."
            self._session = secrets.token_urlsafe(32)
            self._expires = time.monotonic() + SESSION_SECONDS
            return 200, self._session

    def sign_out(self) -> None:
        with self._lock:
            self._session = ""
            self._expires = 0.0


def cookie(value: str) -> str:
    return f"{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS if value else 0}"
