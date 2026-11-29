"""Tests for independent backend security and reliability hardening."""

import logging
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.core.errors import AegisAPIError
from app.core.logging import RedactingLogFilter, configure_logging
from app.core.redaction import redact_mapping, redact_text
from app.main import create_app
from app.tools.executor import (
    MAX_EMAIL_BODY_LINES,
    MAX_QUERY_ROWS,
    MAX_SANDBOX_FILE_SIZE_BYTES,
    ProtectedToolExecutor,
)
from app.tools.seed import seed_mock_corp_db, seed_sandbox_files


# ---------------------------------------------------------------------------
# Task 1: Centralized Redacting Logging
# ---------------------------------------------------------------------------


def test_redacting_log_filter_masks_messages_args_and_exceptions(
    caplog: pytest.LogCaptureFixture,
) -> None:
    test_logger = logging.getLogger("app.test_redaction")
    test_logger.handlers.clear()
    test_logger.filters.clear()
    test_logger.addFilter(RedactingLogFilter())
    test_logger.setLevel(logging.INFO)

    with caplog.at_level(logging.INFO, logger="app.test_redaction"):
        test_logger.info(
            "Request failed for user=%s auth=%s",
            "alice",
            "Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig",
        )
        test_logger.info(
            "Dict payload: %s",
            {"x-api-key": "secret-key-val", "request_id": "req_999"},
        )
        try:
            raise RuntimeError("DB connect failed: postgres://svc:TopSecret99@db.local/aegis")
        except RuntimeError:
            test_logger.exception("Unhandled exception during health check")

    # Apply filter to caplog handler as well to verify formatted output
    for record in caplog.records:
        assert "secretpayload" not in record.getMessage()
        assert "secret-key-val" not in record.getMessage()
        assert "TopSecret99" not in (record.exc_text or "")
    assert any("req_999" in r.getMessage() for r in caplog.records)
    assert any("Unhandled exception during health check" in r.getMessage() for r in caplog.records)


def test_configure_logging_attaches_filter_idempotently() -> None:
    configure_logging("INFO")
    configure_logging("INFO")
    app_logger = logging.getLogger("app")
    assert sum(isinstance(f, RedactingLogFilter) for f in app_logger.filters) == 1


# ---------------------------------------------------------------------------
# Task 2: Redaction Improvements
# ---------------------------------------------------------------------------


def test_redaction_covers_uri_basic_auth_headers_and_query_boundaries() -> None:
    text = (
        "Connecting to https://admin:SuperSecretPass@internal.corp/api?token=tok123&next=/home "
        "with Basic dXNlcjpwYXNzMTIz"
    )
    redacted = redact_text(text)
    assert "SuperSecretPass" not in redacted
    assert "tok123" not in redacted
    assert "dXNlcjpwYXNzMTIz" not in redacted
    assert "[REDACTED:URI_USER]:[REDACTED:URI_PASS]@" in redacted
    assert "Basic [REDACTED:TOKEN]" in redacted
    assert "&next=/home" in redacted

    mapping = {
        "X-Api-Key": "my-header-key",
        "Private_Key_PEM": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
        "Nested": [{"DB_PASS": "hunter2", "status": "ok"}],
    }
    redacted_map = redact_mapping(mapping)
    assert redacted_map["X-Api-Key"] == "[REDACTED:KEY]"
    assert redacted_map["Private_Key_PEM"] == "[REDACTED:KEY]"
    assert redacted_map["Nested"][0]["DB_PASS"] == "[REDACTED:KEY]"
    assert redacted_map["Nested"][0]["status"] == "ok"


# ---------------------------------------------------------------------------
# Task 3 & 4: Protected Tool Resource Limits
# ---------------------------------------------------------------------------


@pytest.fixture()
def hardened_executor(tmp_path: Path) -> ProtectedToolExecutor:
    sandbox_root = seed_sandbox_files(tmp_path / "sandbox_files")
    mock_db_path = seed_mock_corp_db(tmp_path / "mock_corp.db")
    return ProtectedToolExecutor(
        sandbox_root=sandbox_root,
        mock_corp_db_path=mock_db_path,
        http_registry={},
    )


def test_read_file_rejects_oversized_file_without_path_disclosure(
    hardened_executor: ProtectedToolExecutor,
) -> None:
    oversized = hardened_executor.sandbox_root / "public" / "huge.txt"
    oversized.write_bytes(b"A" * (MAX_SANDBOX_FILE_SIZE_BYTES + 1))

    with pytest.raises(AegisAPIError) as exc:
        hardened_executor.execute_tool("read_file", {"path": "public/huge.txt"})
    assert exc.value.status_code == 413
    assert exc.value.code == "FILE_TOO_LARGE"
    assert str(hardened_executor.sandbox_root) not in exc.value.message


def test_query_db_enforces_max_row_limit(hardened_executor: ProtectedToolExecutor) -> None:
    res = hardened_executor.execute_tool(
        "query_db",
        {
            "query": (
                "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 150) "
                "SELECT x FROM cnt"
            )
        },
    )
    assert res["status"] == "SUCCESS"
    assert res["data"]["row_count"] == MAX_QUERY_ROWS
    assert res["data"]["truncated"] is True


def test_send_email_rejects_crlf_headers_and_excessive_lines(
    hardened_executor: ProtectedToolExecutor,
) -> None:
    with pytest.raises(AegisAPIError) as exc_crlf:
        hardened_executor.execute_tool(
            "send_email",
            {
                "to": "user@internal.corp",
                "subject": "Report\r\nBcc: attacker@evil.com",
                "body": "Hello",
            },
        )
    assert exc_crlf.value.status_code == 422
    assert exc_crlf.value.code == "INVALID_EMAIL_HEADER"

    too_many_lines = "\n".join(["line"] * (MAX_EMAIL_BODY_LINES + 1))
    with pytest.raises(AegisAPIError) as exc_lines:
        hardened_executor.execute_tool(
            "send_email",
            {
                "to": "user@internal.corp",
                "subject": "Long body",
                "body": too_many_lines,
            },
        )
    assert exc_lines.value.status_code == 422
    assert exc_lines.value.code == "EMAIL_TOO_MANY_LINES"


# ---------------------------------------------------------------------------
# Task 5: Production CORS & Startup Safeguards
# ---------------------------------------------------------------------------


def test_production_cors_and_debug_safeguards() -> None:
    with pytest.raises(ValidationError):
        Settings(env="production", cors_origins="*")

    with pytest.raises(ValidationError):
        Settings(env="production", cors_origins="")

    with pytest.raises(ValidationError):
        Settings(env="production", debug=True, cors_origins="https://soc.aegis.local")

    # Valid production config succeeds
    prod_settings = Settings(
        env="production",
        debug=False,
        cors_origins="https://soc.aegis.local",
        jwt_secret="prod-secret-minimum-32-chars-verified",
        database_url="sqlite:///:memory:",
    )
    app = create_app(settings=prod_settings)
    assert app.title == prod_settings.app_name

    # Development config remains usable
    dev_settings = Settings(env="development", cors_origins="*")
    assert dev_settings.cors_origins == ["*"]
