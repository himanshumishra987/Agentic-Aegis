"""Recursive sensitive-data redaction utilities for logs and audit persistence."""

import re
from typing import Any

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "password",
        "passwd",
        "db_pass",
        "passphrase",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "x_api_key",
        "x_auth_token",
        "authorization",
        "auth_header",
        "private_key",
        "private_key_pem",
        "jwt",
    }
)

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
        ),
        "[REDACTED:PEM_KEY]",
    ),
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@"),
        r"\1[REDACTED:URI_USER]:[REDACTED:URI_PASS]@",
    ),
    (re.compile(r"\baegis_(?:live|ag)_[A-Za-z0-9_-]{8,}\b"), "[REDACTED:AEGIS_TOKEN]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:AWS_KEY]"),
    (
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED:SLACK_TOKEN]"),
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{10,}\b"), "[REDACTED:STRIPE_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED:GOOGLE_API_KEY]"),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"), "[REDACTED:API_KEY]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDACTED:TOKEN]"),
    (re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{4,}"), "Basic [REDACTED:TOKEN]"),
    (
        re.compile(
            r"(?i)\b([a-z0-9_]*(?:password|passwd|secret|api_key|apikey|token))\s*([=:])\s*([^\s,;'\">&]+)"
        ),
        r"\1\2[REDACTED:SECRET]",
    ),
)

_MAX_REDACTION_DEPTH = 32


def redact_text(text: str) -> str:
    """Mask known secrets, tokens, URI credentials, and private keys inside a string."""
    redacted = text
    for pattern, replacement in _REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def _is_sensitive_key(key: str) -> bool:
    normalized = key.strip().lower().replace("-", "_")
    return normalized in _SENSITIVE_KEY_NAMES or any(
        suffix in normalized for suffix in ("_password", "_secret", "_token", "_api_key")
    )


def redact_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively redact sensitive fields and secret patterns from arbitrary structures."""
    if depth > _MAX_REDACTION_DEPTH:
        return "[REDACTED:MAX_DEPTH]"
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for raw_key, item in value.items():
            key_str = str(raw_key)
            if _is_sensitive_key(key_str) and not isinstance(item, (dict, list, tuple)):
                result[key_str] = "[REDACTED:KEY]" if item is not None else None
            else:
                result[key_str] = redact_value(item, depth=depth + 1)
        return result
    if isinstance(value, list):
        return [redact_value(item, depth=depth + 1) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item, depth=depth + 1) for item in value]
    return value


def redact_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Redact a dictionary payload while preserving non-sensitive forensic metadata."""
    redacted = redact_value(data)
    return redacted if isinstance(redacted, dict) else {}
