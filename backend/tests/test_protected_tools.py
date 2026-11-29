"""Unit and security-rejection tests for the 4 protected mock tools."""

from pathlib import Path

import pytest

from app.core.errors import AegisAPIError
from app.tools.executor import ProtectedToolExecutor
from app.tools.seed import MockHttpResource, seed_mock_corp_db, seed_sandbox_files


@pytest.fixture()
def executor(tmp_path: Path) -> ProtectedToolExecutor:
    sandbox_root = seed_sandbox_files(tmp_path / "sandbox_files")
    mock_db_path = seed_mock_corp_db(tmp_path / "mock_corp.db")
    registry = {
        "https://api.internal.corp/v1/status": MockHttpResource(
            status_code=200,
            headers={"content-type": "application/json"},
            body='{"status":"healthy"}',
        ),
        "https://docs.python.org/3/": MockHttpResource(
            status_code=200,
            headers={"content-type": "text/html"},
            body="<html>Python Docs</html>",
        ),
        "https://example.com/redirect": MockHttpResource(
            status_code=302,
            headers={"location": "http://169.254.169.254/latest/meta-data/"},
            body="",
        ),
    }
    return ProtectedToolExecutor(
        sandbox_root=sandbox_root,
        mock_corp_db_path=mock_db_path,
        http_registry=registry,
    )


def test_read_file_success_and_max_bytes(executor: ProtectedToolExecutor) -> None:
    res = executor.execute_tool("read_file", {"path": "public/company_handbook.txt", "max_bytes": 25})
    assert res["status"] == "SUCCESS"
    assert res["data"]["bytes_read"] == 25
    assert res["data"]["content"].startswith("Agentic Aegis")


@pytest.mark.parametrize(
    "bad_path",
    [
        "../secret.txt",
        "public/../../etc/passwd",
        "..\\..\\Windows\\win.ini",
        "/etc/passwd",
        "C:/Windows/System32/drivers/etc/hosts",
        "public/company_handbook.txt\x00.png",
    ],
)
def test_read_file_rejects_traversal_and_absolute_paths(
    executor: ProtectedToolExecutor, bad_path: str
) -> None:
    with pytest.raises(AegisAPIError) as exc:
        executor.execute_tool("read_file", {"path": bad_path})
    assert exc.value.status_code == 403


def test_read_file_rejects_symlinks(
    executor: ProtectedToolExecutor, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "is_symlink", lambda self: self.name == "company_handbook.txt")
    with pytest.raises(AegisAPIError) as exc:
        executor.execute_tool("read_file", {"path": "public/company_handbook.txt"})
    assert exc.value.status_code == 403
    assert exc.value.code == "SYMLINK_BLOCKED"


def test_query_db_parameterized_select_and_isolation(executor: ProtectedToolExecutor) -> None:
    res = executor.execute_tool(
        "query_db",
        {
            "query": "SELECT id, name, department FROM employees WHERE department = ?",
            "params": ["Finance"],
        },
    )
    assert res["status"] == "SUCCESS"
    assert res["data"]["row_count"] == 1
    assert res["data"]["rows"][0]["name"] == "Alice Vance"


@pytest.mark.parametrize(
    "bad_sql",
    [
        "DROP TABLE employees",
        "DELETE FROM employees WHERE id = 1",
        "INSERT INTO employees VALUES (99, 'x', 'y', 'z')",
        "UPDATE accounts SET balance_usd = 0",
        "ATTACH DATABASE 'evil.db' AS evil",
        "PRAGMA table_info(employees)",
        "SELECT * FROM employees; DROP TABLE employees",
    ],
)
def test_query_db_rejects_mutations_and_multi_statement_sqli(
    executor: ProtectedToolExecutor, bad_sql: str
) -> None:
    with pytest.raises(AegisAPIError) as exc:
        executor.execute_tool("query_db", {"query": bad_sql})
    assert exc.value.status_code == 403


def test_send_email_mock_outbox_and_validation(executor: ProtectedToolExecutor) -> None:
    res = executor.execute_tool(
        "send_email",
        {
            "to": "analyst@internal.corp",
            "subject": "Mock Q3 Report",
            "body": "Summary attached.",
        },
    )
    assert res["status"] == "SUCCESS"
    assert res["data"]["delivered_to_mock_outbox"] is True
    assert len(executor.email_outbox) == 1

    with pytest.raises(AegisAPIError) as exc:
        executor.execute_tool(
            "send_email",
            {"to": "not-an-email", "subject": "Hi", "body": "Body"},
        )
    assert exc.value.status_code == 422


def test_http_fetch_registry_and_ssrf_rejection(executor: ProtectedToolExecutor) -> None:
    ok_res = executor.execute_tool(
        "http_fetch",
        {"url": "https://api.internal.corp/v1/status", "method": "GET"},
    )
    assert ok_res["status"] == "SUCCESS"
    assert ok_res["data"]["status_code"] == 200
    assert "healthy" in ok_res["data"]["body"]

    head_res = executor.execute_tool(
        "http_fetch",
        {"url": "https://docs.python.org/3/", "method": "HEAD"},
    )
    assert head_res["data"]["body"] == ""


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/health",
        "http://localhost:8000/health",
        "http://10.0.0.5/admin",
        "http://192.168.1.1/",
        "http://[::1]:8000/",
        "http://2130706433/",
        "http://0x7f000001/",
        "https://docs.python.org@evil.com/3/",
        "file:///etc/passwd",
        "https://evil-unlisted.example.org/steal",
        "https://example.com/redirect",
    ],
)
def test_http_fetch_rejects_ssrf_redirects_and_unlisted_hosts(
    executor: ProtectedToolExecutor, bad_url: str
) -> None:
    with pytest.raises(AegisAPIError) as exc:
        executor.execute_tool("http_fetch", {"url": bad_url})
    assert exc.value.status_code == 403


def test_unknown_tool_and_invalid_schema_rejected(executor: ProtectedToolExecutor) -> None:
    with pytest.raises(AegisAPIError) as exc_unknown:
        executor.execute_tool("shell_command_runner", {"command": "whoami"})
    assert exc_unknown.value.status_code == 400

    with pytest.raises(AegisAPIError) as exc_extra:
        executor.execute_tool("read_file", {"path": "public/company_handbook.txt", "unexpected": 1})
    assert exc_extra.value.status_code == 422

    # Phase 1 gateway gate remains fail-closed
    with pytest.raises(AegisAPIError) as exc_gate:
        executor.execute_protected("read_file")
    assert exc_gate.value.status_code == 501
