"""Cryptographic helpers for agent tokens, Argon2id passwords, and HS256 JWTs."""

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import jwt
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.errors import AegisAPIError

AGENT_TOKEN_PREFIX = "aegis_live_"
LEGACY_AGENT_TOKEN_PREFIXES = ("aegis_live_", "aegis_ag_")
MIN_JWT_SECRET_LENGTH = 32

_password_hasher = PasswordHash((Argon2Hasher(),))


def hash_agent_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of an agent Bearer token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_agent_token() -> tuple[str, str, str]:
    """Generate a new opaque agent token, returning (raw_token, key_prefix, token_hash)."""
    raw_token = f"{AGENT_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    key_prefix = raw_token[:16]
    token_hash = hash_agent_token(raw_token)
    return raw_token, key_prefix, token_hash


def verify_agent_token(raw_token: str, expected_hash: str) -> bool:
    """Verify an agent token against its stored SHA-256 hash in constant time."""
    if not raw_token or not raw_token.startswith(LEGACY_AGENT_TOKEN_PREFIXES):
        return False
    if len(expected_hash) != 64:
        return False
    candidate_hash = hash_agent_token(raw_token)
    return hmac.compare_digest(candidate_hash, expected_hash)


def hash_password(plain_password: str) -> str:
    """Hash a dashboard user password using Argon2id."""
    if not plain_password or not plain_password.strip():
        raise ValueError("Password must not be empty.")
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash, failing closed on errors."""
    if not plain_password or not password_hash:
        return False
    try:
        return _password_hasher.verify(plain_password, password_hash)
    except Exception:
        return False


def _validate_jwt_secret(secret_key: str) -> None:
    if not secret_key or len(secret_key) < MIN_JWT_SECRET_LENGTH:
        raise ValueError(
            f"JWT secret must be explicitly configured and at least {MIN_JWT_SECRET_LENGTH} characters."
        )


def create_access_token(
    *,
    subject: str,
    username: str,
    role: str,
    token_version: int,
    secret_key: str,
    expires_minutes: int = 60,
    issuer: str = "agentic-aegis",
) -> str:
    """Encode a signed HS256 JWT with required identity, role, and expiration claims."""
    _validate_jwt_secret(secret_key)
    if expires_minutes <= 0:
        raise ValueError("expires_minutes must be positive.")

    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": subject,
        "username": username,
        "role": role,
        "token_version": token_version,
        "iss": issuer,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expires_minutes)).timestamp()),
        "jti": uuid4().hex,
    }
    return jwt.encode(payload, secret_key, algorithm="HS256")


def decode_access_token(
    token: str,
    *,
    secret_key: str,
    issuer: str = "agentic-aegis",
) -> dict[str, Any]:
    """Decode and validate an HS256 JWT, failing closed with 401 on any invalid claim."""
    _validate_jwt_secret(secret_key)
    if not token or token.startswith(LEGACY_AGENT_TOKEN_PREFIXES):
        raise AegisAPIError(
            status_code=401,
            code="UNAUTHORIZED",
            message="Invalid operator bearer token.",
        )

    try:
        claims = jwt.decode(
            token,
            secret_key,
            algorithms=["HS256"],
            issuer=issuer,
            options={"require": ["exp", "iat", "sub", "username", "role", "token_version"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AegisAPIError(
            status_code=401,
            code="TOKEN_EXPIRED",
            message="Operator session token has expired.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise AegisAPIError(
            status_code=401,
            code="UNAUTHORIZED",
            message="Invalid or malformed operator session token.",
        ) from exc

    return dict(claims)
