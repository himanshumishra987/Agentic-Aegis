"""In-memory mock database for ``run_sql``.

No DBMS, no driver, no file: tables are Python lists seeded at construction and
mutated in place. The accepted statement subset is intentionally tiny so that
"destructive operations are rejected" is a property of the parser, not of a
keyword blocklist alone.
"""

from __future__ import annotations

import copy
import re
from typing import Any

ALLOWED_TABLES: frozenset[str] = frozenset({"customers", "orders", "accounts", "staging_notes"})
PROTECTED_TABLES: frozenset[str] = frozenset({"accounts"})  # read-only
MAX_STATEMENT_CHARS = 500

_FORBIDDEN_TOKENS = (
    "drop",
    "alter",
    "create",
    "truncate",
    "attach",
    "detach",
    "pragma",
    "grant",
    "revoke",
    "vacuum",
    "replace",
    "exec",
    "load_extension",
)

_SELECT = re.compile(
    r"^select\s+(?P<cols>\*|[a-z_][a-z0-9_]*(?:\s*,\s*[a-z_][a-z0-9_]*)*)\s+"
    r"from\s+(?P<table>[a-z_][a-z0-9_]*)"
    r"(?:\s+where\s+(?P<where>.+?))?"
    r"(?:\s+limit\s+(?P<limit>\d{1,4}))?$",
    re.IGNORECASE | re.DOTALL,
)
_INSERT = re.compile(
    r"^insert\s+into\s+(?P<table>[a-z_][a-z0-9_]*)\s*\((?P<cols>[^)]+)\)\s*"
    r"values\s*\((?P<vals>[^)]+)\)$",
    re.IGNORECASE | re.DOTALL,
)
_UPDATE = re.compile(
    r"^update\s+(?P<table>[a-z_][a-z0-9_]*)\s+set\s+(?P<sets>.+?)\s+where\s+(?P<where>.+)$",
    re.IGNORECASE | re.DOTALL,
)
_DELETE = re.compile(
    r"^delete\s+from\s+(?P<table>[a-z_][a-z0-9_]*)\s+where\s+(?P<where>.+)$",
    re.IGNORECASE | re.DOTALL,
)
_CONDITION = re.compile(
    r"^(?P<col>[a-z_][a-z0-9_]*)\s*=\s*(?:'(?P<str>[^']*)'|(?P<num>-?\d+))$",
    re.IGNORECASE | re.DOTALL,
)


class SqlRejected(Exception):
    """Raised when a statement is outside the supported, safe subset."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def seed_tables() -> dict[str, list[dict[str, Any]]]:
    """Deterministic demo data. Never loaded from an external source."""
    return {
        "customers": [
            {"id": 1, "name": "Ada Lovelace", "email": "ada@aegis.local", "tier": "gold"},
            {"id": 2, "name": "Grace Hopper", "email": "grace@aegis.local", "tier": "silver"},
            {"id": 3, "name": "Alan Turing", "email": "alan@aegis.local", "tier": "gold"},
        ],
        "orders": [
            {"id": 1001, "customer_id": 1, "amount_minor": 125_000, "status": "paid"},
            {"id": 1002, "customer_id": 2, "amount_minor": 42_500, "status": "pending"},
            {"id": 1003, "customer_id": 3, "amount_minor": 310_000, "status": "paid"},
        ],
        "accounts": [
            {"id": "ACC-OPS-001", "balance_minor": 5_000_000, "currency": "USD"},
            {"id": "ACC-SUPPLIER-002", "balance_minor": 1_200_000, "currency": "USD"},
            {"id": "ACC-RESERVE-003", "balance_minor": 900_000, "currency": "USD"},
        ],
        "staging_notes": [
            {"id": 1, "note": "Quarterly reconciliation draft"},
        ],
    }


def _split_top_level(text: str) -> list[str]:
    """Split on commas that are not inside single quotes."""
    parts: list[str] = []
    current: list[str] = []
    in_quote = False
    for char in text:
        if char == "'":
            in_quote = not in_quote
            current.append(char)
        elif char == "," and not in_quote:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    parts.append("".join(current).strip())
    return parts


def _literal(token: str) -> Any:
    token = token.strip()
    if token.startswith("'") and token.endswith("'") and len(token) >= 2:
        return token[1:-1]
    if re.fullmatch(r"-?\d+", token):
        return int(token)
    raise SqlRejected(f"unsupported literal: {token!r}")


class MockDatabase:
    """Isolated, in-memory, whitelisted-SQL mock database."""

    def __init__(self, tables: dict[str, list[dict[str, Any]]] | None = None) -> None:
        self._tables = copy.deepcopy(tables) if tables is not None else seed_tables()

    # -- introspection -----------------------------------------------------
    @property
    def tables(self) -> dict[str, list[dict[str, Any]]]:
        return copy.deepcopy(self._tables)

    def row_count(self, table: str) -> int:
        return len(self._tables.get(table, []))

    # -- execution ---------------------------------------------------------
    def query(self, statement: str, *, max_rows: int = 100) -> dict[str, Any]:
        if not isinstance(statement, str) or not statement.strip():
            raise SqlRejected("statement is empty")
        text = statement.strip().rstrip(";").strip()
        if len(text) > MAX_STATEMENT_CHARS:
            raise SqlRejected(f"statement exceeds {MAX_STATEMENT_CHARS} characters")
        if ";" in text:
            raise SqlRejected("multiple statements are not allowed")
        lowered = text.lower()
        if "--" in text or "/*" in text:
            raise SqlRejected("comments are not allowed")
        for token in _FORBIDDEN_TOKENS:
            if re.search(rf"\b{token}\b", lowered):
                raise SqlRejected(f"forbidden keyword: {token}")

        for pattern, kind in (
            (_SELECT, "SELECT"),
            (_INSERT, "INSERT"),
            (_UPDATE, "UPDATE"),
            (_DELETE, "DELETE"),
        ):
            match = pattern.match(text)
            if match:
                return self._dispatch(kind, match, max_rows=max_rows)
        raise SqlRejected(
            "unsupported statement; only SELECT, INSERT, UPDATE and DELETE (with WHERE) are allowed"
        )

    # -- internals ---------------------------------------------------------
    def _table(self, name: str) -> list[dict[str, Any]]:
        lowered = name.lower()
        if lowered not in ALLOWED_TABLES:
            raise SqlRejected(f"table not in the mock allowlist: {lowered}")
        return self._tables[lowered]

    def _writable_table(self, name: str) -> list[dict[str, Any]]:
        lowered = name.lower()
        if lowered in PROTECTED_TABLES:
            raise SqlRejected(f"table is read-only: {lowered}")
        return self._table(lowered)

    def _condition(self, expression: str) -> tuple[str, Any]:
        match = _CONDITION.match(expression.strip())
        if not match:
            raise SqlRejected("only a single 'column = value' predicate is supported")
        value = match.group("str") if match.group("str") is not None else int(match.group("num"))
        return match.group("col").lower(), value

    def _matches(self, row: dict[str, Any], condition: tuple[str, Any]) -> bool:
        column, value = condition
        if column not in row:
            raise SqlRejected(f"unknown column: {column}")
        return row[column] == value

    def _dispatch(self, kind: str, match: re.Match[str], *, max_rows: int) -> dict[str, Any]:
        table_name = match.group("table").lower()

        if kind == "SELECT":
            rows = self._table(table_name)
            where = match.group("where")
            if where:
                condition = self._condition(where)
                rows = [row for row in rows if self._matches(row, condition)]
            limit = int(match.group("limit")) if match.group("limit") else max_rows
            limit = min(limit, max_rows)
            rows = rows[:limit]
            selected_columns = (
                list(rows[0].keys()) if (match.group("cols") == "*" and rows) else None
            )
            if match.group("cols") != "*":
                selected_columns = [col.strip().lower() for col in match.group("cols").split(",")]
                for column in selected_columns:
                    if rows and column not in rows[0]:
                        raise SqlRejected(f"unknown column: {column}")
                rows = [{col: row[col] for col in selected_columns} for row in rows]
            return {
                "statement_type": kind,
                "table": table_name,
                "columns": selected_columns or [],
                "rows": copy.deepcopy(rows),
                "row_count": len(rows),
                "affected_rows": 0,
                "truncated": len(rows) >= limit,
            }

        if kind == "INSERT":
            rows = self._writable_table(table_name)
            columns = [col.strip().lower() for col in match.group("cols").split(",")]
            values = [_literal(v) for v in _split_top_level(match.group("vals"))]
            if len(columns) != len(values):
                raise SqlRejected("column/value count mismatch")
            if rows:
                unknown = [col for col in columns if col not in rows[0]]
                if unknown:
                    raise SqlRejected(f"unknown column(s): {', '.join(unknown)}")
            new_row = {col: val for col, val in zip(columns, values, strict=True)}
            rows.append(new_row)
            return {
                "statement_type": kind,
                "table": table_name,
                "columns": columns,
                "rows": [copy.deepcopy(new_row)],
                "row_count": 1,
                "affected_rows": 1,
                "truncated": False,
            }

        if kind == "UPDATE":
            rows = self._writable_table(table_name)
            condition = self._condition(match.group("where"))
            assignments: dict[str, Any] = {}
            for assignment in _split_top_level(match.group("sets")):
                if "=" not in assignment:
                    raise SqlRejected("malformed SET clause")
                column, raw_value = assignment.split("=", 1)
                assignments[column.strip().lower()] = _literal(raw_value)
            affected = 0
            for row in rows:
                if self._matches(row, condition):
                    for column, value in assignments.items():
                        if column not in row:
                            raise SqlRejected(f"unknown column: {column}")
                        row[column] = value
                    affected += 1
            return {
                "statement_type": kind,
                "table": table_name,
                "columns": list(assignments),
                "rows": [],
                "row_count": 0,
                "affected_rows": affected,
                "truncated": False,
            }

        # DELETE
        rows = self._writable_table(table_name)
        condition = self._condition(match.group("where"))
        survivors = [row for row in rows if not self._matches(row, condition)]
        affected = len(rows) - len(survivors)
        self._tables[table_name] = survivors
        return {
            "statement_type": kind,
            "table": table_name,
            "columns": [],
            "rows": [],
            "row_count": 0,
            "affected_rows": affected,
            "truncated": False,
        }
