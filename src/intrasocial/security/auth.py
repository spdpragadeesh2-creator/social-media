"""Password hashing, HMAC session tokens, and API key utilities."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any


class TokenError(Exception):
    """Raised when an access token is malformed, invalid, or expired."""


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    """Hash a password using PBKDF2-HMAC-SHA256 with 600,000 iterations."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = bytes.fromhex(salt_hex) if salt_hex else os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)
    return digest.hex(), salt.hex()


def verify_password(password: str, stored_hash_hex: str, stored_salt_hex: str) -> bool:
    """Verify a plaintext password against stored PBKDF2-HMAC-SHA256 hash and salt."""
    if not password or not stored_hash_hex or not stored_salt_hex:
        return False
    try:
        candidate_hash, _ = hash_password(password, salt_hex=stored_salt_hex)
    except ValueError:
        return False
    return hmac.compare_digest(candidate_hash, stored_hash_hex)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode((text + padding).encode("ascii"))


def create_access_token(
    user_id: str,
    username: str,
    role: str,
    secret_key: str,
    ttl_seconds: int = 43200,
) -> str:
    """Create a signed HMAC-SHA256 bearer token with expiration and unique token ID."""
    now = int(time.time())
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "INTRASOCIAL"}).encode("utf-8"))
    payload_dict = {
        "sub": user_id,
        "username": username,
        "role": role,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(16),
    }
    payload = _b64url_encode(json.dumps(payload_dict, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def verify_access_token(token: str, secret_key: str) -> dict[str, Any]:
    """Validate token signature and expiry, returning decoded claims."""
    if not token or token.count(".") != 2:
        raise TokenError("Malformed authentication token.")
    header_b64, payload_b64, sig_b64 = token.split(".")
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception as exc:
        raise TokenError("Invalid token signature encoding.") from exc
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise TokenError("Invalid token signature.")
    try:
        claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise TokenError("Invalid token payload.") from exc
    exp = claims.get("exp")
    if not isinstance(exp, int) or exp < int(time.time()):
        raise TokenError("Session token has expired.")
    if not claims.get("sub") or not claims.get("jti"):
        raise TokenError("Token missing required subject claims.")
    return claims


def generate_api_key() -> tuple[str, str]:
    """Generate a prefixed external integration API key and its SHA-256 digest."""
    raw_key = f"isk_{secrets.token_urlsafe(32)}"
    return raw_key, hash_api_key(raw_key)


def hash_api_key(raw_key: str) -> str:
    """Hash an API key for secure at-rest comparison."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
