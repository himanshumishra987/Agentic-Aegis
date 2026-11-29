"""Unit and rejection tests for Stage 2A core utilities."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.core.database import build_engine, immediate_transaction
from app.core.errors import AegisAPIError
from app.core.fingerprint import generate_request_fingerprint, verify_request_fingerprint
from app.core.pattern_safety import MAX_PATTERN_LENGTH, validate_regex_pattern
from app.core.redaction import redact_mapping, redact_text
from app.core.security import (
    AGENT_TOKEN_PREFIX,
    create_access_token,
    decode_access_token,
    generate_agent_token,
    hash_password,
    verify_agent_token,
    verify_password,
)

TEST_JWT_SECRET = "aegis-test-signing-secret-key-minimum-32-chars"


def test_redaction_masks_secrets_and_preserves_forensics() -> None:
    payload = {
        "request_id": "req_abc123",
        "tool_name": "send_email",
        "risk_score": 85,
        "password": "SuperSecretPassword123!",
        "api_key": "AKIAIOSFODNN7EXAMPLE",
        "nested": {
            "authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "note": (
                "Leak aegis_ag_abcdefghijklmnopqrstuvwxyz123456 "
                "and ghp_1234567890abcdefghijklmnopqr "
                "and sk_live_1234567890abcdef "
                "and xoxb-1234567890-abcdef123456"
            ),
            "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
        },
        "inline": "password=my_secret_pw token=tok_12345678",
    }
    redacted = redact_mapping(payload)

    assert redacted["request_id"] == "req_abc123"
    assert redacted["tool_name"] == "send_email"
    assert redacted["risk_score"] == 85
    assert redacted["password"] == "[REDACTED:KEY]"
    assert redacted["api_key"] == "[REDACTED:KEY]"
    assert redacted["nested"]["authorization"] == "[REDACTED:KEY]"
    assert "aegis_ag_" not in redacted["nested"]["note"]
    assert "ghp_" not in redacted["nested"]["note"]
    assert "sk_live_" not in redacted["nested"]["note"]
    assert "xoxb-" not in redacted["nested"]["note"]
    assert "[REDACTED:PEM_KEY]" in redacted["nested"]["pem"]
    assert "my_secret_pw" not in redacted["inline"]
    assert "tok_12345678" not in redacted["inline"]
    assert redact_text("Bearer my_secret_bearer_token_123") == "Bearer [REDACTED:TOKEN]"


def test_fingerprint_consistency_and_tamper_detection() -> None:
    fp1 = generate_request_fingerprint(
        agent_id="agt_1",
        session_id="sess_1",
        tool_name="query_db",
        arguments={"b": 2, "a": {"y": 10, "x": 20}},
        policy_version=3,
    )
    fp2 = generate_request_fingerprint(
        agent_id="agt_1",
        session_id="sess_1",
        tool_name="query_db",
        arguments={"a": {"x": 20, "y": 10}, "b": 2},
        policy_version=3,
    )
    assert fp1 == fp2
    assert len(fp1) == 64
    assert verify_request_fingerprint(
        fp1,
        agent_id="agt_1",
        session_id="sess_1",
        tool_name="query_db",
        arguments={"a": {"x": 20, "y": 10}, "b": 2},
        policy_version=3,
    )
    assert not verify_request_fingerprint(
        fp1,
        agent_id="agt_1",
        session_id="sess_1",
        tool_name="query_db",
        arguments={"a": {"x": 20, "y": 999}, "b": 2},
        policy_version=3,
    )
    with pytest.raises(ValueError):
        generate_request_fingerprint(
            agent_id="agt_1",
            session_id="sess_1",
            tool_name="query_db",
            arguments={"val": float("nan")},
            policy_version=1,
        )


def test_agent_token_generation_and_verification() -> None:
    raw, prefix, token_hash = generate_agent_token()
    assert raw.startswith(AGENT_TOKEN_PREFIX)
    assert prefix == raw[:16]
    assert len(token_hash) == 64
    assert verify_agent_token(raw, token_hash) is True
    assert verify_agent_token(raw + "x", token_hash) is False
    assert verify_agent_token("wrong_prefix_token", token_hash) is False
    assert verify_agent_token(raw, "short_hash") is False


def test_argon2id_password_hashing_and_rejection() -> None:
    pw_hash = hash_password("CorrectHorseBatteryStaple!99")
    assert pw_hash.startswith("$argon2id$")
    assert verify_password("CorrectHorseBatteryStaple!99", pw_hash) is True
    assert verify_password("WrongPassword", pw_hash) is False
    assert verify_password("", pw_hash) is False
    assert verify_password("anything", "not-a-valid-hash") is False
    with pytest.raises(ValueError):
        hash_password("   ")


def test_jwt_creation_validation_and_rejection() -> None:
    token = create_access_token(
        subject="usr_01",
        username="soc_admin",
        role="ADMIN",
        token_version=1,
        secret_key=TEST_JWT_SECRET,
        expires_minutes=15,
    )
    claims = decode_access_token(token, secret_key=TEST_JWT_SECRET)
    assert claims["sub"] == "usr_01"
    assert claims["username"] == "soc_admin"
    assert claims["role"] == "ADMIN"
    assert claims["token_version"] == 1

    # Expired token rejected
    expired_payload = {
        "sub": "usr_01",
        "username": "soc_admin",
        "role": "ADMIN",
        "token_version": 1,
        "iss": "agentic-aegis",
        "iat": int((datetime.now(timezone.utc) - timedelta(minutes=10)).timestamp()),
        "exp": int((datetime.now(timezone.utc) - timedelta(minutes=1)).timestamp()),
    }
    expired_jwt = jwt.encode(expired_payload, TEST_JWT_SECRET, algorithm="HS256")
    with pytest.raises(AegisAPIError) as exc_exp:
        decode_access_token(expired_jwt, secret_key=TEST_JWT_SECRET)
    assert exc_exp.value.status_code == 401
    assert exc_exp.value.code == "TOKEN_EXPIRED"

    # Missing required claim rejected
    incomplete_jwt = jwt.encode(
        {
            "sub": "usr_01",
            "iss": "agentic-aegis",
            "iat": int(datetime.now(timezone.utc).timestamp()),
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp()),
        },
        TEST_JWT_SECRET,
        algorithm="HS256",
    )
    with pytest.raises(AegisAPIError) as exc_inc:
        decode_access_token(incomplete_jwt, secret_key=TEST_JWT_SECRET)
    assert exc_inc.value.status_code == 401

    # Agent token rejected as operator JWT
    with pytest.raises(AegisAPIError):
        decode_access_token("aegis_ag_notajwt", secret_key=TEST_JWT_SECRET)

    # Short secret rejected
    with pytest.raises(ValueError):
        create_access_token(
            subject="u",
            username="u",
            role="ADMIN",
            token_version=1,
            secret_key="too-short",
        )


@pytest.mark.parametrize(
    "bad_pattern",
    [
        "",
        "   ",
        "abc\x00def",
        "a" * (MAX_PATTERN_LENGTH + 1),
        "[unclosed",
        "(a+)+",
        "(.*)*",
        "(a|aa)+",
        r"(a)\1+",
    ],
)
def test_pattern_safety_rejects_invalid_and_redos_patterns(bad_pattern: str) -> None:
    with pytest.raises(AegisAPIError) as exc:
        validate_regex_pattern(bad_pattern)
    assert exc.value.status_code == 422


def test_pattern_safety_accepts_safe_regex() -> None:
    compiled = validate_regex_pattern(r"\b(?:DROP|ALTER)\s+TABLE\b")
    assert compiled.search("DROP TABLE users") is not None


def test_sqlite_immediate_transaction_commit_rollback_and_locking(tmp_path: Path) -> None:
    db_path = tmp_path / "tx_test.db"
    test_engine = build_engine(f"sqlite:///{db_path.as_posix()}")
    try:
        with immediate_transaction(test_engine) as session:
            session.execute(text("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)"))
            session.execute(text("INSERT INTO items (id, name) VALUES (1, 'committed')"))

        # Exception triggers full rollback
        with pytest.raises(RuntimeError):
            with immediate_transaction(test_engine) as session:
                session.execute(text("INSERT INTO items (id, name) VALUES (2, 'rolled_back')"))
                raise RuntimeError("abort")

        with test_engine.connect() as conn:
            rows = conn.execute(text("SELECT id, name FROM items")).fetchall()
        assert rows == [(1, "committed")]

        # Concurrent BEGIN IMMEDIATE acquires write lock and blocks second writer immediately
        short_timeout_engine = build_engine(f"sqlite:///{db_path.as_posix()}?timeout=0.05")
        try:
            with immediate_transaction(test_engine) as session1:
                session1.execute(text("INSERT INTO items (id, name) VALUES (3, 'locked')"))
                with pytest.raises(OperationalError):
                    with short_timeout_engine.connect() as conn2:
                        conn2.exec_driver_sql("PRAGMA busy_timeout=50;")
                        conn2.exec_driver_sql("BEGIN IMMEDIATE")
        finally:
            short_timeout_engine.dispose()
    finally:
        test_engine.dispose()
