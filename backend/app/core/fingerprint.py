"""Deterministic canonical JSON request fingerprinting for approval binding."""

import hashlib
import hmac
import json
from collections.abc import Mapping
from typing import Any


def canonicalize_request_payload(
    *,
    agent_id: str,
    session_id: str,
    tool_name: str,
    arguments: Mapping[str, Any] | None,
    policy_version: int,
) -> str:
    """Serialize request binding fields into deterministic canonical JSON."""
    payload = {
        "agent_id": agent_id,
        "session_id": session_id,
        "tool_name": tool_name,
        "arguments": dict(arguments) if arguments is not None else {},
        "policy_version": policy_version,
    }
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def generate_request_fingerprint(
    *,
    agent_id: str,
    session_id: str,
    tool_name: str,
    arguments: Mapping[str, Any] | None,
    policy_version: int,
) -> str:
    """Return a 64-character hex SHA-256 fingerprint bound to the exact request."""
    canonical = canonicalize_request_payload(
        agent_id=agent_id,
        session_id=session_id,
        tool_name=tool_name,
        arguments=arguments,
        policy_version=policy_version,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_request_fingerprint(
    expected_fingerprint: str,
    *,
    agent_id: str,
    session_id: str,
    tool_name: str,
    arguments: Mapping[str, Any] | None,
    policy_version: int,
) -> bool:
    """Verify a stored request fingerprint using constant-time comparison."""
    actual = generate_request_fingerprint(
        agent_id=agent_id,
        session_id=session_id,
        tool_name=tool_name,
        arguments=arguments,
        policy_version=policy_version,
    )
    return hmac.compare_digest(actual, expected_fingerprint)
