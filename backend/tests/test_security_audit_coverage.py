"""Additional independent security, boundary, config, and error-envelope tests."""

from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.config import Settings
from app.core.errors import AegisAPIError
from app.core.fingerprint import generate_request_fingerprint
from app.core.redaction import redact_mapping, redact_value
from app.core.security import (
    create_access_token,
    decode_access_token,
    verify_agent_token,
)
from app.main import create_app
from app.tools.executor import ProtectedToolExecutor
from app.tools.seed import MockHttpResource, seed_mock_corp_db, seed_sandbox_files

TEST_JWT_SECRET = "aegis-test-signing-secret-key-minimum-32-chars"


# ---------------------------------------------------------------------------
# Task 2: Authentication & Crypto Utility Boundary Tests
# ---------------------------------------------------------------------------


def test_jwt_rejects_alg_none_wrong_secret_wrong_issuer_and_bad_config() -> None:
    valid_token = create_access_token(
        subject="usr_01",
        username="admin",
        role="ADMIN",
        token_version=1,
        secret_key=TEST_JWT_SECRET,
    )

    # Wrong signing secret
    with pytest.raises(AegisAPIError) as exc_secret:
        decode_access_token(valid_token, secret_key="different-secret-key-at-least-32-chars")
    assert exc_secret.value.status_code == 401
    assert exc_secret.value.code == "UNAUTHORIZED"

    # Wrong issuer
    with pytest.raises(AegisAPIError) as exc_iss:
        decode_access_token(valid_token, secret_key=TEST_JWT_SECRET, issuer="wrong-issuer")
    assert exc_iss.value.status_code == 401

    # alg=none unsigned token rejected
    unsigned_token = jwt.encode(
        {
            "sub": "usr_01",
            "username": "admin",
            "role": "ADMIN",
            "token_version": 1,
            "iss": "agentic-aegis",
            "iat": 1700000000,
            "exp": 9999999999,
        },
        key=None,
        algorithm="none",
    )
    with pytest.raises(AegisAPIError) as exc_none:
        decode_access_token(unsigned_token, secret_key=TEST_JWT_SECRET)
    assert exc_none.value.status_code == 401

    # Invalid TTL & short secret configuration fail closed
    with pytest.raises(ValueError):
        create_access_token(
            subject="usr_01",
            username="admin",
            role="ADMIN",
            token_version=1,
            secret_key=TEST_JWT_SECRET,
            expires_minutes=0,
        )
    with pytest.raises(ValueError):
        decode_access_token(valid_token, secret_key="short-secret")


def test_verify_agent_token_rejects_empty_and_malformed_inputs() -> None:
    valid_hex = "a" * 64
    assert verify_agent_token("", valid_hex) is False
    assert verify_agent_token("   ", valid_hex) is False
    assert verify_agent_token("Bearer aegis_ag_1234567890", valid_hex) is False


# ---------------------------------------------------------------------------
# Task 4: Redaction, Fingerprinting, Config & Error Envelope Tests
# ---------------------------------------------------------------------------


def test_redaction_covers_google_aws_temp_github_pat_and_depth_limit() -> None:
    payload = {
        "google_key": "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGt123",
        "aws_temp": "ASIAIOSFODNN7EXAMPLE",
        "gh_pat": "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
        "nullable_secret": None,
        "password": None,
    }
    redacted = redact_mapping(payload)
    assert "[REDACTED:GOOGLE_API_KEY]" in redacted["google_key"]
    assert "[REDACTED:AWS_KEY]" in redacted["aws_temp"]
    assert "[REDACTED:GITHUB_TOKEN]" in redacted["gh_pat"]
    assert redacted["password"] is None

    deep: dict[str, object] = {"leaf": "value"}
    for _ in range(40):
        deep = {"next": deep}
    redacted_deep = redact_value(deep)
    assert "MAX_DEPTH" in str(redacted_deep)


def test_fingerprint_edge_cases() -> None:
    fp_none = generate_request_fingerprint(
        agent_id="agt_1",
        session_id="sess_1",
        tool_name="read_file",
        arguments=None,
        policy_version=1,
    )
    fp_empty = generate_request_fingerprint(
        agent_id="agt_1",
        session_id="sess_1",
        tool_name="read_file",
        arguments={},
        policy_version=1,
    )
    assert fp_none == fp_empty

    fp_list_a = generate_request_fingerprint(
        agent_id="agt_1",
        session_id="sess_1",
        tool_name="query_db",
        arguments={"params": [1, 2]},
        policy_version=1,
    )
    fp_list_b = generate_request_fingerprint(
        agent_id="agt_1",
        session_id="sess_1",
        tool_name="query_db",
        arguments={"params": [2, 1]},
        policy_version=1,
    )
    assert fp_list_a != fp_list_b

    fp_v2 = generate_request_fingerprint(
        agent_id="agt_1",
        session_id="sess_1",
        tool_name="read_file",
        arguments={},
        policy_version=2,
    )
    assert fp_empty != fp_v2


def test_settings_validation_and_cors_parsing() -> None:
    cfg = Settings(cors_origins="http://localhost:5173, http://127.0.0.1:5173")
    assert cfg.cors_origins == ["http://localhost:5173", "http://127.0.0.1:5173"]

    with pytest.raises(ValidationError):
        Settings(port=0)
    with pytest.raises(ValidationError):
        Settings(port=70000)


def test_error_envelope_for_405_and_unhandled_500() -> None:
    app = create_app(Settings(env="test", database_url="sqlite:///:memory:"))

    @app.get("/_test_boom")
    def _boom() -> None:
        raise RuntimeError("sensitive internal db connection string")

    with TestClient(app, raise_server_exceptions=False) as test_client:
        resp_405 = test_client.delete("/health")
        assert resp_405.status_code == 405
        assert resp_405.json()["error"]["code"] == "METHOD_NOT_ALLOWED"

        resp_500 = test_client.get("/_test_boom")
        assert resp_500.status_code == 500
        body_500 = resp_500.json()
        assert body_500["error"]["code"] == "INTERNAL_SERVER_ERROR"
        assert "sensitive internal" not in body_500["error"]["message"]


# ---------------------------------------------------------------------------
# Task 3: Protected Tool Boundary & Isolation Tests
# ---------------------------------------------------------------------------


@pytest.fixture()
def isolated_executor(tmp_path: Path) -> ProtectedToolExecutor:
    sandbox_root = seed_sandbox_files(tmp_path / "sandbox_files")
    mock_db_path = seed_mock_corp_db(tmp_path / "mock_corp.db")
    registry = {
        "https://api.internal.corp/v1/status": MockHttpResource(
            status_code=200,
            headers={"content-type": "application/json"},
            body='{"status":"healthy"}',
        ),
    }
    return ProtectedToolExecutor(
        sandbox_root=sandbox_root,
        mock_corp_db_path=mock_db_path,
        http_registry=registry,
    )


def test_read_file_boundaries_and_directory_rejection(
    isolated_executor: ProtectedToolExecutor,
) -> None:
    with pytest.raises(AegisAPIError) as exc_dir:
        isolated_executor.execute_tool("read_file", {"path": "public"})
    assert exc_dir.value.status_code == 403

    with pytest.raises(AegisAPIError) as exc_encoded:
        isolated_executor.execute_tool("read_file", {"path": "%2e%2e/secret.txt"})
    assert exc_encoded.value.status_code == 404

    with pytest.raises(AegisAPIError) as exc_zero:
        isolated_executor.execute_tool("read_file", {"path": "public/company_handbook.txt", "max_bytes": 0})
    assert exc_zero.value.status_code == 422

    with pytest.raises(AegisAPIError) as exc_large:
        isolated_executor.execute_tool(
            "read_file", {"path": "public/company_handbook.txt", "max_bytes": 32769}
        )
    assert exc_large.value.status_code == 422


def test_query_db_cte_trailing_semicolon_and_missing_db(
    isolated_executor: ProtectedToolExecutor, tmp_path: Path
) -> None:
    cte_res = isolated_executor.execute_tool(
        "query_db",
        {"query": "WITH fin AS (SELECT id, name FROM employees) SELECT * FROM fin;"},
    )
    assert cte_res["status"] == "SUCCESS"
    assert cte_res["data"]["row_count"] == 3

    missing_exec = ProtectedToolExecutor(
        sandbox_root=isolated_executor.sandbox_root,
        mock_corp_db_path=tmp_path / "does_not_exist.db",
        http_registry={},
    )
    with pytest.raises(AegisAPIError) as exc_missing:
        missing_exec.execute_tool("query_db", {"query": "SELECT 1"})
    assert exc_missing.value.status_code == 503


def test_send_email_rejects_empty_fields_and_extra_keys(
    isolated_executor: ProtectedToolExecutor,
) -> None:
    with pytest.raises(AegisAPIError) as exc_empty:
        isolated_executor.execute_tool(
            "send_email", {"to": "a@example.com", "subject": "", "body": "hi"}
        )
    assert exc_empty.value.status_code == 422

    with pytest.raises(AegisAPIError) as exc_extra:
        isolated_executor.execute_tool(
            "send_email",
            {"to": "a@example.com", "subject": "Hi", "body": "hi", "bcc": "evil@x.com"},
        )
    assert exc_extra.value.status_code == 422


@pytest.mark.parametrize(
    ("args", "expected_status"),
    [
        ({"url": "https://api.internal.corp/v1/status", "method": "POST"}, 422),
        ({"url": "http://172.16.0.1/internal"}, 403),
        ({"url": "http://0.0.0.0:8000/"}, 403),
        ({"url": "http://metadata.local/"}, 403),
        ({"url": "http://%31%32%37%2e%30%2e%30%2e%31/"}, 403),
    ],
)
def test_http_fetch_additional_ssrf_and_method_rejections(
    isolated_executor: ProtectedToolExecutor, args: dict[str, str], expected_status: int
) -> None:
    with pytest.raises(AegisAPIError) as exc:
        isolated_executor.execute_tool("http_fetch", args)
    assert exc.value.status_code == expected_status
