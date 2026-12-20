"""Password hashing (scrypt), JWTs, API keys and Stripe signature verification."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import time
from datetime import timedelta

from jose import JWTError, jwt

from .db import utcnow

SECRET = os.getenv("JWT_SECRET", "dev-only-change-me")
ALGO = "HS256"
TOKEN_TTL = timedelta(minutes=int(os.getenv("TOKEN_TTL_MIN", "60")))


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, salt_b64, dk_b64 = stored.split("$")
    except ValueError:
        return False
    dk = hashlib.scrypt(pw.encode(), salt=base64.b64decode(salt_b64), n=2**14, r=8, p=1)
    return hmac.compare_digest(dk, base64.b64decode(dk_b64))


def create_token(user_id: int) -> str:
    return jwt.encode({"sub": str(user_id), "exp": utcnow() + TOKEN_TTL, "typ": "access"},
                      SECRET, ALGO)


def decode_token(token: str) -> int | None:
    try:
        data = jwt.decode(token, SECRET, algorithms=[ALGO])
        return int(data["sub"]) if data.get("typ") == "access" else None
    except (JWTError, KeyError, ValueError):
        return None


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def new_api_key() -> tuple[str, str, str]:
    """Returns (full key shown once, prefix for display/lookup, hash to store)."""
    raw = "sk_live_" + secrets.token_urlsafe(32)
    return raw, raw[:12], sha256(raw)


def new_invite_token() -> tuple[str, str]:
    t = secrets.token_urlsafe(24)
    return t, sha256(t)


def verify_stripe_signature(payload: bytes, header: str, secret: str,
                            tolerance: int = 300) -> bool:
    """Implements Stripe's `t=…,v1=…` scheme (HMAC-SHA256 of '{t}.{payload}')."""
    try:
        parts = dict(p.split("=", 1) for p in header.split(","))
        ts = int(parts["t"])
    except (ValueError, KeyError):
        return False
    if abs(time.time() - ts) > tolerance:
        return False
    expected = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, parts.get("v1", ""))
