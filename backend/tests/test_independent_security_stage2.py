"""Tests for final independent backend security improvements."""

import logging
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.errors import AegisAPIError
from app.core.pattern_safety import (
    MAX_GROUPS,
    MAX_LOOKAROUNDS,
    MAX_QUANTIFIER_BOUND,
    MAX_QUANTIFIERS,
    validate_regex_pattern,
)
from app.main import create_app
from app.tools.executor import ProtectedToolExecutor
from app.tools.seed import seed_mock_corp_db, seed_sandbox_files


# ---------------------------------------------------------------------------
# Task 1: Regex Pattern Safety Hardening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "valid_pattern",
    [
        r"\d{4}-\d{2}-\d{2}",
        r"[A-Za-z0-9_]{3,32}",
        r"\b(?:SELECT|WITH)\b",
        r"(?=.*[A-Z])(?=.*\d)[A-Za-z\d]{8,20}",
    ],
)
def test_pattern_safety_preserves_valid_bounded_patterns(valid_pattern: str) -> None:
    compiled = validate_regex_pattern(valid_pattern)
    assert compiled.pattern == valid_pattern


@pytest.mark.parametrize(
    "unsafe_pattern",
    [
        f"a{{{MAX_QUANTIFIER_BOUND + 1}}}",
        f"a{{1,{MAX_QUANTIFIER_BOUND + 1}}}",
        "(a{1,5})+",
        "(a{2,}){2,}",
        "([a-z]{1,10})*",
        "(a)" * (MAX_GROUPS + 1),
        "a?" * (MAX_QUANTIFIERS + 1),
        "(?=a)" * (MAX_LOOKAROUNDS + 1),
        r"(?P<unclosed",
    ],
)
def test_pattern_safety_rejects_excessive_bounds_and_complexity(unsafe_pattern: str) -> None:
    with pytest.raises(AegisAPIError) as exc:
        validate_regex_pattern(unsafe_pattern)
    assert exc.value.status_code == 422


# ---------------------------------------------------------------------------
# Task 2: SQLite Query CPU Protection (set_progress_handler)
# ---------------------------------------------------------------------------


def test_query_db_cpu_budget_interrupts_heavy_query_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sandbox_root = seed_sandbox_files(tmp_path / "sandbox_files")
    mock_db_path = seed_mock_corp_db(tmp_path / "mock_corp.db")

    tracked_handlers: list[tuple[object, int]] = []
    orig_connect = sqlite3.connect

    class _TrackedConn(sqlite3.Connection):
        def set_progress_handler(self, handler, n: int) -> None:  # type: ignore[override]
            tracked_handlers.append((handler, n))
            super().set_progress_handler(handler, n)

    monkeypatch.setattr(
        "app.tools.executor.sqlite3.connect",
        lambda *a, **kw: orig_connect(*a, factory=_TrackedConn, **kw),
    )

    bounded_executor = ProtectedToolExecutor(
        sandbox_root=sandbox_root,
        mock_corp_db_path=mock_db_path,
        http_registry={},
        max_query_vm_steps=500,
    )

    # 1. Normal query succeeds and resets progress handler
    ok_res = bounded_executor.execute_tool(
        "query_db",
        {"query": "SELECT id, name FROM employees WHERE id = ?", "params": [1]},
    )
    assert ok_res["data"]["row_count"] == 1
    assert tracked_handlers[-1] == (None, 0)

    # 2. Heavy recursive CTE interrupted by VM step budget without leaking paths/SQL
    with pytest.raises(AegisAPIError) as exc_cpu:
        bounded_executor.execute_tool(
            "query_db",
            {
                "query": (
                    "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 100000) "
                    "SELECT COUNT(*) AS total FROM cnt"
                )
            },
        )
    assert exc_cpu.value.status_code == 408
    assert exc_cpu.value.code == "QUERY_EXECUTION_LIMIT_EXCEEDED"
    assert str(mock_db_path) not in exc_cpu.value.message
    assert tracked_handlers[-1] == (None, 0)

    # 3. SQLite error (missing table) cleans up progress handler and hides DB path
    with pytest.raises(AegisAPIError) as exc_sql:
        bounded_executor.execute_tool("query_db", {"query": "SELECT * FROM nonexistent_table"})
    assert exc_sql.value.status_code == 400
    assert str(mock_db_path) not in exc_sql.value.message
    assert tracked_handlers[-1] == (None, 0)

    # 4. Subsequent normal query succeeds cleanly
    ok_after = bounded_executor.execute_tool(
        "query_db",
        {"query": "SELECT account_id FROM accounts ORDER BY account_id"},
    )
    assert ok_after["data"]["row_count"] == 2


# ---------------------------------------------------------------------------
# Task 3: Environment & TestClient Log-Redaction Integration
# ---------------------------------------------------------------------------


def test_testclient_logging_redacts_secrets_and_preserves_request_id(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = create_app(Settings(env="test", database_url="sqlite:///:memory:"))
    route_logger = logging.getLogger("app.test_integration")

    @app.get("/_test_log_secret")
    def _log_and_fail() -> None:
        route_logger.info(
            "Incoming headers: %s",
            {
                "Authorization": "Bearer top-secret-jwt-value",
                "x-api-key": "aegis_ag_testsecret1234567890",
                "trace": "ok",
            },
        )
        try:
            raise RuntimeError("Failed with env_secret=SuperEnvPass99 and https://svc:Pw123@db.local/x")
        except RuntimeError:
            route_logger.exception("Simulated failure")
            raise

    with caplog.at_level(logging.INFO, logger="app.test_integration"):
        with TestClient(app, raise_server_exceptions=False) as client:
            resp = client.get("/_test_log_secret", headers={"X-Request-ID": "req_custom_42"})

    assert resp.status_code == 500
    assert resp.headers["X-Request-ID"] == "req_custom_42"
    body = resp.json()
    assert body["error"]["code"] == "INTERNAL_SERVER_ERROR"
    assert body["error"]["request_id"] == "req_custom_42"
    assert "SuperEnvPass99" not in body["error"]["message"]

    for record in caplog.records:
        msg = record.getMessage()
        assert "top-secret-jwt-value" not in msg
        assert "aegis_ag_testsecret1234567890" not in msg
        assert "SuperEnvPass99" not in (record.exc_text or "")
        assert "Pw123" not in (record.exc_text or "")
    assert any("trace" in r.getMessage() for r in caplog.records)
