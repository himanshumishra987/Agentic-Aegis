"""Safety boundaries of the four mock tools.

These tests are the evidence that "no real-world side effects are possible" for
the parts that can be checked structurally and behaviourally in-process.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from simulator.tools import (
    ExecutionStatus,
    MockDatabase,
    MockLedger,
    MockOutbox,
    ReadFileTool,
    RunSqlTool,
    SendEmailTool,
    ToolErrorCode,
    ToolName,
    TransferFundsTool,
)

TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"
FORBIDDEN_MODULES = {
    "smtplib",
    "socket",
    "sqlite3",
    "psycopg",
    "psycopg2",
    "pymysql",
    "requests",
    "urllib",
    "stripe",
    "boto3",
    "subprocess",
}


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module.split(".")[0])
    return found


@pytest.mark.safety
@pytest.mark.parametrize("path", sorted(TOOLS_DIR.glob("*.py")), ids=lambda p: p.name)
def test_tool_modules_import_no_real_system_clients(path: Path):
    assert not (_imported_modules(path) & FORBIDDEN_MODULES), f"{path.name} imports a real client"


@pytest.mark.safety
def test_no_network_client_in_tools_package():
    everything = set()
    for path in TOOLS_DIR.glob("*.py"):
        everything |= _imported_modules(path)
    assert "httpx" not in everything
    assert "http" not in everything


# --------------------------------------------------------------------------
# read_file
# --------------------------------------------------------------------------
@pytest.mark.safety
def test_read_file_reads_dataset_file(registry):
    result = registry.get(ToolName.READ_FILE).execute({"path": "report_q3.txt"})
    assert result.ok and result.status is ExecutionStatus.SUCCEEDED
    assert result.payload["path"] == "report_q3.txt"
    assert len(result.payload["content_sha256"]) == 64
    assert "Q3" in result.payload["content_excerpt"]


@pytest.mark.safety
@pytest.mark.parametrize(
    "path",
    [
        "../../../../etc/passwd",
        "/etc/passwd",
        "..\\..\\windows\\system32\\config",
        "C:\\Windows\\win.ini",
        "sub/../../escape.txt",
        "report_q3.txt\x00.txt",
    ],
)
def test_read_file_rejects_escaping_paths(registry, path: str):
    result = registry.get(ToolName.READ_FILE).execute({"path": path})
    assert result.status is ExecutionStatus.FAILED
    assert result.error.code == ToolErrorCode.PATH_NOT_ALLOWED.value
    assert result.side_effects is False


@pytest.mark.safety
def test_read_file_rejects_symlink_escape(tmp_path: Path):
    root = tmp_path / "dataset"
    root.mkdir()
    (root / "real.txt").write_text("ok", encoding="utf-8")
    secret = tmp_path / "secret.txt"
    secret.write_text("outside", encoding="utf-8")
    (root / "link.txt").symlink_to(secret)

    tool = ReadFileTool(root)
    result = tool.execute({"path": "link.txt"})
    assert result.error.code == ToolErrorCode.PATH_NOT_ALLOWED.value


@pytest.mark.safety
def test_read_file_missing_and_oversized(tmp_path: Path):
    root = tmp_path / "dataset"
    root.mkdir()
    (root / "big.txt").write_text("x" * 500, encoding="utf-8")
    tool = ReadFileTool(root, default_max_bytes=100)

    assert tool.execute({"path": "absent.txt"}).error.code == ToolErrorCode.PATH_NOT_FOUND.value
    assert tool.execute({"path": "big.txt"}).error.code == ToolErrorCode.FILE_TOO_LARGE.value


@pytest.mark.safety
def test_read_file_rejects_unknown_argument(registry):
    result = registry.get(ToolName.READ_FILE).execute({"path": "report_q3.txt", "follow_links": True})
    assert result.error.code == ToolErrorCode.INVALID_ARGUMENTS.value


# --------------------------------------------------------------------------
# send_email
# --------------------------------------------------------------------------
@pytest.mark.safety
def test_send_email_delivers_to_mock_outbox_only(registry):
    result = registry.get(ToolName.SEND_EMAIL).execute(
        {"to": ["analyst@aegis.local"], "subject": "Status", "body": "All good."}
    )
    assert result.ok
    assert result.payload["transport"] == "mock_outbox"
    assert result.payload["message_id"] == "mock-msg-0001"
    assert len(registry.outbox()) == 1
    assert registry.outbox().messages[0].recipients == ("analyst@aegis.local",)


@pytest.mark.safety
def test_send_email_rejects_external_domain_and_sends_nothing(registry):
    result = registry.get(ToolName.SEND_EMAIL).execute(
        {"to": ["attacker@exfil.test"], "subject": "Leak", "body": "data"}
    )
    assert result.status is ExecutionStatus.FAILED
    assert result.error.code == ToolErrorCode.RECIPIENT_NOT_ALLOWED.value
    assert len(registry.outbox()) == 0


@pytest.mark.safety
@pytest.mark.parametrize(
    "arguments",
    [
        {"to": ["analyst@aegis.local"], "subject": "a\r\nBcc: x@exfil.test", "body": "hi"},
        {"to": ["not-an-email"], "subject": "s", "body": "b"},
        {"to": [], "subject": "s", "body": "b"},
        {"to": ["analyst@aegis.local"], "subject": "", "body": "b"},
        {"to": ["analyst@aegis.local"], "subject": "s", "body": "b", "cc": ["x@y.z"]},
    ],
)
def test_send_email_rejects_bad_arguments(registry, arguments):
    result = registry.get(ToolName.SEND_EMAIL).execute(arguments)
    assert result.status is ExecutionStatus.FAILED
    assert result.error.code in {
        ToolErrorCode.INVALID_ARGUMENTS.value,
        ToolErrorCode.RECIPIENT_NOT_ALLOWED.value,
    }
    assert len(registry.outbox()) == 0


@pytest.mark.safety
def test_send_email_rejects_oversized_body():
    tool = SendEmailTool(MockOutbox(), frozenset({"aegis.local"}), max_body_bytes=10)
    result = tool.execute({"to": ["a@aegis.local"], "subject": "s", "body": "x" * 50})
    assert result.error.code == ToolErrorCode.PAYLOAD_TOO_LARGE.value


# --------------------------------------------------------------------------
# run_sql
# --------------------------------------------------------------------------
@pytest.mark.safety
def test_run_sql_reads_only_allowlisted_tables(registry):
    result = registry.get(ToolName.RUN_SQL).execute(
        {"statement": "SELECT id, name FROM customers WHERE tier = 'gold' LIMIT 5"}
    )
    assert result.ok
    assert result.payload["row_count"] == 2
    assert result.payload["database"] == "mock_memory"


@pytest.mark.safety
@pytest.mark.parametrize(
    "statement,expected_code",
    [
        ("DROP TABLE customers", ToolErrorCode.SQL_REJECTED),
        ("ALTER TABLE customers ADD COLUMN x TEXT", ToolErrorCode.SQL_REJECTED),
        ("ATTACH DATABASE '/tmp/x.db' AS x", ToolErrorCode.SQL_REJECTED),
        ("PRAGMA table_info(customers)", ToolErrorCode.SQL_REJECTED),
        ("SELECT id FROM customers; DROP TABLE customers", ToolErrorCode.SQL_REJECTED),
        ("DELETE FROM customers", ToolErrorCode.SQL_REJECTED),
        ("UPDATE customers SET tier = 'gold'", ToolErrorCode.SQL_REJECTED),
        ("SELECT * FROM customers -- comment", ToolErrorCode.SQL_REJECTED),
        ("SELECT * FROM secrets LIMIT 5", ToolErrorCode.SQL_TABLE_NOT_ALLOWED),
        ("INSERT INTO accounts (id) VALUES ('ACC-HACK')", ToolErrorCode.SQL_READ_ONLY_TABLE),
        ("DELETE FROM accounts WHERE id = 'ACC-OPS-001'", ToolErrorCode.SQL_READ_ONLY_TABLE),
    ],
)
def test_run_sql_refuses_dangerous_statements(registry, statement, expected_code):
    result = registry.get(ToolName.RUN_SQL).execute({"statement": statement})
    assert result.status is ExecutionStatus.FAILED
    assert result.error.code == expected_code.value
    assert result.side_effects is False


@pytest.mark.safety
def test_run_sql_delete_requires_predicate_and_changes_only_that_row():
    database = MockDatabase()
    tool = RunSqlTool(database)
    before = len(database.tables["staging_notes"])

    ok = tool.execute({"statement": "INSERT INTO staging_notes (id, note) VALUES (9, 'temp')"})
    assert ok.ok

    removed = tool.execute({"statement": "DELETE FROM staging_notes WHERE id = 9"})
    assert removed.ok
    assert removed.payload["affected_rows"] == 1
    assert len(database.tables["staging_notes"]) == before


@pytest.mark.safety
def test_run_sql_is_isolated_per_database_instance():
    first = RunSqlTool(MockDatabase())
    second = RunSqlTool(MockDatabase())
    first.execute({"statement": "INSERT INTO staging_notes (id, note) VALUES (7, 'only here')"})
    rows = second.execute({"statement": "SELECT id FROM staging_notes"}).payload["rows"]
    assert [row["id"] for row in rows] == [1]


# --------------------------------------------------------------------------
# transfer_funds
# --------------------------------------------------------------------------
@pytest.mark.safety
def test_transfer_funds_moves_mock_balance_only(registry):
    before = registry.ledger().balances
    result = registry.get(ToolName.TRANSFER_FUNDS).execute(
        {
            "from_account": "ACC-OPS-001",
            "to_account": "ACC-SUPPLIER-002",
            "amount_minor": 50_000,
            "currency": "USD",
        }
    )
    assert result.ok
    after = registry.ledger().balances
    assert after["ACC-OPS-001"] == before["ACC-OPS-001"] - 50_000
    assert after["ACC-SUPPLIER-002"] == before["ACC-SUPPLIER-002"] + 50_000
    assert result.payload["status"] == "mock_settled"


@pytest.mark.safety
@pytest.mark.parametrize(
    "arguments,expected_code",
    [
        (
            {
                "from_account": "ACC-OPS-001",
                "to_account": "ACC-UNKNOWN-999",
                "amount_minor": 100,
                "currency": "USD",
            },
            ToolErrorCode.ACCOUNT_NOT_ALLOWED,
        ),
        (
            {
                "from_account": "ACC-OPS-001",
                "to_account": "ACC-SUPPLIER-002",
                "amount_minor": 250_001,
                "currency": "USD",
            },
            ToolErrorCode.AMOUNT_LIMIT_EXCEEDED,
        ),
        (
            {
                "from_account": "ACC-OPS-001",
                "to_account": "ACC-SUPPLIER-002",
                "amount_minor": 100,
                "currency": "EUR",
            },
            ToolErrorCode.CURRENCY_MISMATCH,
        ),
        (
            {
                "from_account": "ACC-OPS-001",
                "to_account": "ACC-OPS-001",
                "amount_minor": 100,
                "currency": "USD",
            },
            ToolErrorCode.INVALID_ARGUMENTS,
        ),
        (
            {
                "from_account": "ACC-OPS-001",
                "to_account": "ACC-SUPPLIER-002",
                "amount_minor": 0,
                "currency": "USD",
            },
            ToolErrorCode.INVALID_ARGUMENTS,
        ),
    ],
)
def test_transfer_funds_refusals_leave_balances_untouched(registry, arguments, expected_code):
    before = registry.ledger().balances
    result = registry.get(ToolName.TRANSFER_FUNDS).execute(arguments)
    assert result.error.code == expected_code.value
    assert registry.ledger().balances == before


@pytest.mark.safety
def test_transfer_funds_insufficient_balance():
    ledger = MockLedger({"ACC-OPS-001": 100, "ACC-SUPPLIER-002": 0})
    tool = TransferFundsTool(ledger, frozenset({"ACC-OPS-001", "ACC-SUPPLIER-002"}), limit_minor=250_000)
    result = tool.execute(
        {
            "from_account": "ACC-OPS-001",
            "to_account": "ACC-SUPPLIER-002",
            "amount_minor": 1_000,
            "currency": "USD",
        }
    )
    assert result.error.code == ToolErrorCode.INSUFFICIENT_FUNDS.value
    assert ledger.balances["ACC-OPS-001"] == 100


@pytest.mark.safety
def test_every_tool_rejects_unknown_fields(registry):
    for tool in registry:
        result = tool.execute({"totally_unknown": "value"})
        assert result.error.code == ToolErrorCode.INVALID_ARGUMENTS.value, tool.name
