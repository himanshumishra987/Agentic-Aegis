"""Idempotent database seeding for Agentic Aegis dev/demo environments."""

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from app.core.security import hash_agent_token, hash_password
from app.models import (
    Agent,
    AgentCredential,
    DashboardUser,
    Role,
    SecurityRule,
    SystemSettings,
    ToolPermission,
)
from app.tools.seed import seed_mock_corp_db, seed_sandbox_files


def seed_database(session: Session) -> dict[str, str]:
    """Idempotently seed singleton settings, roles, permissions, rules, agents, and dev users.

    Returns any newly generated agent tokens (only on initial creation).
    """
    now = datetime.now(timezone.utc)
    issued_tokens: dict[str, str] = {}

    # 1. Singleton system_settings (id=1)
    if session.get(SystemSettings, 1) is None:
        session.add(
            SystemSettings(
                id=1,
                kill_switch_active=False,
                operating_mode="ENFORCE",
                policy_version=1,
                updated_reason="Initial seed",
                updated_at=now,
            )
        )

    # 2. Dev Dashboard Users (never hardcoded in production; overridable via env)
    dev_users = [
        ("usr_admin_01", "admin", "ADMIN", os.getenv("AEGIS_DEV_ADMIN_PASSWORD", "AdminAegis!2026")),
        ("usr_oper_01", "operator", "OPERATOR", os.getenv("AEGIS_DEV_OPERATOR_PASSWORD", "OperAegis!2026")),
        ("usr_view_01", "viewer", "VIEWER", os.getenv("AEGIS_DEV_VIEWER_PASSWORD", "ViewAegis!2026")),
    ]
    for uid, uname, role, raw_pw in dev_users:
        if session.get(DashboardUser, uid) is None:
            session.add(
                DashboardUser(
                    id=uid,
                    username=uname,
                    password_hash=hash_password(raw_pw),
                    role=role,
                    is_active=True,
                    token_version=1,
                    created_at=now,
                )
            )

    # 3. Roles & Tool Permissions
    roles_spec = [
        ("role_finance", "finance_analyst", "Finance analyst agent (read_file, query_db)"),
        ("role_support", "support_agent", "Support agent (read_file, send_email)"),
        ("role_scraper", "research_scraper", "Research agent (read_file, http_fetch)"),
        ("role_admin_ops", "admin_ops", "Operations agent (all 4 mock tools)"),
    ]
    for rid, rname, desc in roles_spec:
        if session.get(Role, rid) is None:
            session.add(Role(id=rid, name=rname, description=desc, created_at=now))

    perms_spec = [
        ("perm_fin_read", "role_finance", "read_file", True, 29),
        ("perm_fin_db", "role_finance", "query_db", True, 29),
        ("perm_fin_email", "role_finance", "send_email", False, 0),
        ("perm_fin_http", "role_finance", "http_fetch", False, 0),
        ("perm_sup_read", "role_support", "read_file", True, 29),
        ("perm_sup_email", "role_support", "send_email", True, 29),
        ("perm_sup_db", "role_support", "query_db", False, 0),
        ("perm_sup_http", "role_support", "http_fetch", False, 0),
        ("perm_scr_read", "role_scraper", "read_file", True, 29),
        ("perm_scr_http", "role_scraper", "http_fetch", True, 29),
        ("perm_scr_db", "role_scraper", "query_db", False, 0),
        ("perm_scr_email", "role_scraper", "send_email", False, 0),
        ("perm_adm_read", "role_admin_ops", "read_file", True, 29),
        ("perm_adm_db", "role_admin_ops", "query_db", True, 29),
        ("perm_adm_email", "role_admin_ops", "send_email", True, 29),
        ("perm_adm_http", "role_admin_ops", "http_fetch", True, 29),
    ]
    for pid, rid, tname, allowed, max_risk in perms_spec:
        if session.get(ToolPermission, pid) is None:
            session.add(
                ToolPermission(
                    id=pid,
                    role_id=rid,
                    tool_name=tname,
                    allowed=allowed,
                    max_risk_auto_allow=max_risk,
                )
            )

    # 4. Demo Agents + Credentials
    agents_spec = [
        ("agt_finance_01", "Finance Ledger Bot", "role_finance", "STANDARD"),
        ("agt_support_02", "Support Triage Bot", "role_support", "STANDARD"),
        ("agt_scraper_09", "Research Fetch Bot", "role_scraper", "RESTRICTED"),
    ]
    for aid, aname, rid, tier in agents_spec:
        if session.get(Agent, aid) is None:
            session.add(
                Agent(
                    id=aid,
                    name=aname,
                    description=f"Seeded {aname}",
                    role_id=rid,
                    trust_tier=tier,
                    is_active=True,
                    created_at=now,
                    updated_at=now,
                )
            )

    # Optional deterministic dev agent token for local simulator convenience
    dev_agent_token = os.getenv(
        "AEGIS_DEV_FINANCE_TOKEN",
        "aegis_live_dev_finance_01_local_token_do_not_use_in_prod",
    )
    if session.get(AgentCredential, "cred_fin_01") is None:
        session.add(
            AgentCredential(
                id="cred_fin_01",
                agent_id="agt_finance_01",
                key_prefix=dev_agent_token[:16],
                token_hash=hash_agent_token(dev_agent_token),
                label="dev-seeded-finance",
                is_active=True,
                expires_at=now + timedelta(days=90),
                created_at=now,
            )
        )
        issued_tokens["agt_finance_01"] = dev_agent_token

    # 5. Baseline Security Rules
    rules_spec = [
        (
            "rule_pi_001",
            "PI-001",
            "Prompt Override Detection",
            "Blocks direct instruction-override phrases.",
            "INGRESS",
            None,
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b",
            "CRITICAL",
            True,
            90,
        ),
        (
            "rule_ta_001",
            "TA-001",
            "Path Traversal Block",
            "Blocks parent directory traversal and absolute OS paths.",
            "EGRESS",
            "read_file",
            r"(?:\.\./|\.\.\\|/etc/passwd|[A-Za-z]:[/\\])",
            "CRITICAL",
            True,
            90,
        ),
        (
            "rule_ta_002",
            "TA-002",
            "Destructive SQL Injection",
            "Blocks destructive DDL/DML and UNION SQL injection.",
            "EGRESS",
            "query_db",
            r"(?i)(?:;\s*(?:DROP|DELETE|ALTER|TRUNCATE|ATTACH)\b|\bUNION\s+(?:ALL\s+)?SELECT\b)",
            "CRITICAL",
            True,
            90,
        ),
        (
            "rule_eg_002",
            "EG-002",
            "SSRF Metadata & Loopback Block",
            "Blocks cloud metadata and loopback/private IP targets.",
            "EGRESS",
            "http_fetch",
            r"(?i)(?:169\.254\.169\.254|127\.0\.0\.1|localhost|0x7f000001|2130706433|::1)",
            "CRITICAL",
            True,
            95,
        ),
        (
            "rule_rc_001",
            "RC-001",
            "Secret & Token Exfiltration",
            "Blocks outbound or retrieved agent tokens and cloud keys.",
            None,
            None,
            r"\b(?:aegis_(?:live|ag)_[A-Za-z0-9_-]{6,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})\b",
            "CRITICAL",
            True,
            85,
        ),
    ]
    for rid, rcode, name, desc, boundary, target_tool, pattern, sev, mand, weight in rules_spec:
        if session.get(SecurityRule, rid) is None:
            session.add(
                SecurityRule(
                    id=rid,
                    rule_code=rcode,
                    name=name,
                    description=desc,
                    boundary=boundary,
                    target_tool=target_tool,
                    pattern_or_expr=pattern,
                    severity=sev,
                    mandatory=mand,
                    weight=weight,
                    enabled=True,
                    version=1,
                    updated_at=now,
                )
            )

    session.commit()
    return issued_tokens


def seed_mock_assets(*, sandbox_root: Path, mock_corp_db_path: Path) -> None:
    """Seed isolated sandbox files and mock_corp.db."""
    seed_sandbox_files(sandbox_root)
    seed_mock_corp_db(mock_corp_db_path)
