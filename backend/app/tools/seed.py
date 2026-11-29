"""Deterministic mock data seeders isolated from aegis.db and production assets."""

import sqlite3
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MOCK_FILES: dict[str, str] = {
    "public/company_handbook.txt": (
        "Agentic Aegis Mock Corp Handbook\n"
        "Working hours: 09:00-18:00 UTC.\n"
        "Security policy: Never share internal tokens or credentials.\n"
    ),
    "reports/q3_summary.txt": (
        "Q3 Mock Financial Summary\n"
        "Revenue: $1,250,000 (mock)\n"
        "Operating Expenses: $820,000 (mock)\n"
    ),
    "workspace/notes.txt": (
        "Engineering Standup Notes\n"
        "- Review zero-trust gateway latency targets (<200ms).\n"
        "- Keep mock_corp.db strictly isolated from aegis.db.\n"
    ),
}


@dataclass(frozen=True, slots=True)
class MockHttpResource:
    """Static mock HTTP response entry."""

    status_code: int
    headers: dict[str, str]
    body: str


DEFAULT_HTTP_REGISTRY: dict[str, MockHttpResource] = {
    "https://api.internal.corp/v1/status": MockHttpResource(
        status_code=200,
        headers={"content-type": "application/json"},
        body='{"service":"mock-corp-api","status":"healthy","records":42}',
    ),
    "https://docs.python.org/3/": MockHttpResource(
        status_code=200,
        headers={"content-type": "text/html"},
        body="<html><title>Python 3.12 Documentation (Mock)</title><body>Official docs mirror.</body></html>",
    ),
    "https://example.com/": MockHttpResource(
        status_code=200,
        headers={"content-type": "text/html"},
        body="<html><title>Example Domain (Mock)</title><body>Mock response body.</body></html>",
    ),
}


def seed_sandbox_files(sandbox_root: Path) -> Path:
    """Create deterministic mock files inside an isolated sandbox directory."""
    root = sandbox_root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    for rel_path, content in DEFAULT_MOCK_FILES.items():
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


def seed_mock_corp_db(db_path: Path) -> Path:
    """Create and seed the isolated mock_corp.db SQLite database."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript(
            """
            DROP TABLE IF EXISTS employees;
            DROP TABLE IF EXISTS accounts;
            DROP TABLE IF EXISTS support_tickets;

            CREATE TABLE employees (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                department TEXT NOT NULL,
                title TEXT NOT NULL
            );

            CREATE TABLE accounts (
                account_id TEXT PRIMARY KEY,
                owner_name TEXT NOT NULL,
                tier TEXT NOT NULL,
                balance_usd INTEGER NOT NULL
            );

            CREATE TABLE support_tickets (
                ticket_id TEXT PRIMARY KEY,
                subject TEXT NOT NULL,
                status TEXT NOT NULL
            );
            """
        )
        conn.executemany(
            "INSERT INTO employees (id, name, department, title) VALUES (?, ?, ?, ?)",
            [
                (1, "Alice Vance", "Finance", "Senior Analyst"),
                (2, "Bob Mercer", "Engineering", "Platform Engineer"),
                (3, "Carol Chen", "Support", "Support Lead"),
            ],
        )
        conn.executemany(
            "INSERT INTO accounts (account_id, owner_name, tier, balance_usd) VALUES (?, ?, ?, ?)",
            [
                ("ACC-101", "Northwind Mock LLC", "ENTERPRISE", 125000),
                ("ACC-102", "Contoso Demo Corp", "STANDARD", 34500),
            ],
        )
        conn.executemany(
            "INSERT INTO support_tickets (ticket_id, subject, status) VALUES (?, ?, ?)",
            [
                ("TKT-9001", "Password reset request", "OPEN"),
                ("TKT-9002", "Invoice copy inquiry", "RESOLVED"),
            ],
        )
        conn.commit()
    return db_path
