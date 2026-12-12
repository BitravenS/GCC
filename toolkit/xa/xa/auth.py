"""Users, password hashing, sessions and login throttling (stdlib only)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time

ITERATIONS = 200_000
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
MIN_PASSWORD = 8
ROLES = ("admin", "member")


def hash_password(password: str, iterations: int = ITERATIONS) -> str:
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), iterations).hex()
    return f"pbkdf2_sha256${iterations}${salt}${h}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt, want = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        got = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iters)).hex()
        return hmac.compare_digest(got, want)
    except (ValueError, TypeError, AttributeError):
        return False


_DUMMY = hash_password("dummy-password-for-timing")


class UserStore:
    """users.json: {"name": {"hash": "...", "role": "admin|member"}}, written 0600."""
    def __init__(self, path):
        self.path, self.lock = str(path), threading.Lock()

    def _load(self) -> dict:
        try:
            with open(self.path) as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

    def _save(self, users: dict):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(users, f, indent=2)
        os.replace(tmp, self.path)

    def list(self) -> list:
        return [{"name": n, "role": u["role"]} for n, u in sorted(self._load().items())]

    def count(self) -> int:
        return len(self._load())

    def add(self, name: str, password: str, role: str = "member", overwrite=False):
        if not NAME_RE.match(name):
            raise ValueError("user name: 1-32 letters, digits, . _ -")
        if len(password) < MIN_PASSWORD:
            raise ValueError(f"password must have at least {MIN_PASSWORD} characters")
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        with self.lock:
            users = self._load()
            if name in users and not overwrite:
                raise ValueError(f"user {name!r} exists")
            if name in users and users[name]["role"] == "admin" and role != "admin" and \
                    sum(u["role"] == "admin" for u in users.values()) == 1:
                raise ValueError("cannot demote the last admin")
            users[name] = {"hash": hash_password(password), "role": role}
            self._save(users)

    def set_password(self, name: str, password: str):
        users = self._load()
        if name not in users:
            raise ValueError("no such user")
        self.add(name, password, users[name]["role"], overwrite=True)

    def remove(self, name: str):
        with self.lock:
            users = self._load()
            if name not in users:
                raise ValueError("no such user")
            if users[name]["role"] == "admin" and sum(u["role"] == "admin" for u in users.values()) == 1:
                raise ValueError("cannot delete the last admin")
            del users[name]
            self._save(users)

    def check(self, name: str, password: str):
        """Return the role if the credentials are right else None (same work either way)."""
        u = self._load().get(name if isinstance(name, str) else "")
        ok = verify_password(password if isinstance(password, str) else "", u["hash"] if u else _DUMMY)
        return u["role"] if (u and ok) else None


class Sessions:
    """Login sessions. With `path` they survive a restart: only a SHA-256 of each token is written
    (a leaked file cannot be replayed as a cookie), atomically, readable by the owner only."""

    def __init__(self, ttl=12 * 3600, path=None):
        self.ttl, self.path, self.lock = ttl, path, threading.Lock()
        self.data = self._read()

    @staticmethod
    def _key(token) -> str:
        return hashlib.sha256((token or "").encode()).hexdigest()

    def _read(self) -> dict:
        try:
            with open(self.path) as f:
                data = json.load(f)
            now = time.time()
            return {k: v for k, v in data.items() if isinstance(v, dict) and v.get("exp", 0) > now}
        except (TypeError, OSError, ValueError):
            return {}

    def _write(self):
        if not self.path:
            return
        tmp = f"{self.path}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f)
        os.replace(tmp, self.path)

    def create(self, user: str, role: str) -> str:
        token = secrets.token_urlsafe(32)
        with self.lock:
            self._gc()
            self.data[self._key(token)] = {"user": user, "role": role, "exp": time.time() + self.ttl}
            self._write()
        return token

    def get(self, token):
        k = self._key(token)
        with self.lock:
            s = self.data.get(k)
            if s and s["exp"] > time.time():
                return dict(s)
            if self.data.pop(k, None):
                self._write()
        return None

    def delete(self, token):
        with self.lock:
            if self.data.pop(self._key(token), None):
                self._write()

    def drop_user(self, user):
        with self.lock:
            for k in [k for k, s in self.data.items() if s["user"] == user]:
                del self.data[k]
            self._write()

    def _gc(self):
        now = time.time()
        for k in [k for k, s in self.data.items() if s["exp"] <= now]:
            del self.data[k]


class LoginLimiter:
    """5 failures within `window` lock a key (ip or user name) for 60 s, doubling up to 15 min."""
    def __init__(self, max_fail=5, window=300.0, base_lock=60.0, clock=time.time):
        self.max, self.window, self.base, self.clock = max_fail, window, base_lock, clock
        self.state, self.lock = {}, threading.Lock()

    def locked_for(self, key) -> float:
        with self.lock:
            st = self.state.get(key)
            return max(0.0, st["until"] - self.clock()) if st else 0.0

    def fail(self, key):
        now = self.clock()
        with self.lock:
            st = self.state.setdefault(key, {"fails": [], "until": 0.0, "level": 0})
            st["fails"] = [t for t in st["fails"] if now - t < self.window] + [now]
            if len(st["fails"]) >= self.max:
                st["until"] = now + min(900.0, self.base * (2 ** st["level"]))
                st["level"] += 1
                st["fails"] = []

    def success(self, key):
        with self.lock:
            self.state.pop(key, None)
