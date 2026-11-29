"""Policy enforcement, rule management, system settings, and stats service."""

import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedOperator
from app.core.database import check_db_health, immediate_transaction
from app.core.errors import AegisAPIError
from app.core.pattern_safety import validate_regex_pattern
from app.models import Agent, SecurityRule, SystemSettings, ToolPermission, ToolRequest
from app.schemas.governance import (
    DashboardStatsOut,
    RuleTestResponse,
    SecurityRuleCreate,
    SecurityRuleOut,
    SystemStatusOut,
)
from app.services.audit_service import AuditService


class PolicyService:
    """Manages RBAC permissions, security rules, kill switch, and operating mode."""

    def __init__(self, audit_service: AuditService | None = None) -> None:
        self.audit = audit_service or AuditService()

    def get_system_settings(self, db: Session) -> SystemSettings:
        """Fetch singleton system_settings (id=1), failing closed if uninitialized."""
        settings = db.get(SystemSettings, 1)
        if settings is None:
            raise AegisAPIError(
                status_code=503,
                code="SYSTEM_NOT_INITIALIZED",
                message="System settings singleton has not been initialized.",
            )
        return settings

    def get_system_status(self, db: Session, db_engine: Engine | None = None) -> SystemStatusOut:
        """Return live kill switch, mode, policy version, and DB health."""
        settings = self.get_system_settings(db)
        return SystemStatusOut(
            kill_switch_active=settings.kill_switch_active,
            operating_mode=settings.operating_mode,  # type: ignore[arg-type]
            policy_version=settings.policy_version,
            db_healthy=check_db_health(db_engine),
            updated_at=settings.updated_at,
        )

    def set_kill_switch(
        self,
        db_engine: Engine,
        *,
        action: str,
        reason: str,
        operator: AuthenticatedOperator,
    ) -> SystemStatusOut:
        """Engage (OPERATOR+) or disengage (ADMIN) the global emergency kill switch."""
        if action == "DISENGAGE" and operator.role != "ADMIN":
            raise AegisAPIError(
                status_code=403,
                code="ROLE_INSUFFICIENT",
                message="Only ADMIN operators may disengage the global kill switch.",
            )

        with immediate_transaction(db_engine) as tx:
            settings = self.get_system_settings(tx)
            settings.kill_switch_active = action == "ENGAGE"
            settings.updated_by = operator.operator_id
            settings.updated_reason = reason
            settings.updated_at = datetime.now(timezone.utc)

            self.audit.record_event(
                tx,
                event_type="KILL_SWITCH_ENGAGED" if action == "ENGAGE" else "KILL_SWITCH_DISENGAGED",
                severity="CRITICAL" if action == "ENGAGE" else "WARNING",
                actor_type="USER",
                actor_id=operator.operator_id,
                policy_version=settings.policy_version,
                operating_mode=settings.operating_mode,
                details={"action": action, "reason": reason, "username": operator.username},
            )
            return SystemStatusOut(
                kill_switch_active=settings.kill_switch_active,
                operating_mode=settings.operating_mode,  # type: ignore[arg-type]
                policy_version=settings.policy_version,
                db_healthy=True,
                updated_at=settings.updated_at,
            )

    def set_operating_mode(
        self,
        db_engine: Engine,
        *,
        mode: str,
        reason: str,
        operator: AuthenticatedOperator,
    ) -> SystemStatusOut:
        """Switch operating mode between ENFORCE and SHADOW (ADMIN only)."""
        with immediate_transaction(db_engine) as tx:
            settings = self.get_system_settings(tx)
            prev_mode = settings.operating_mode
            settings.operating_mode = mode
            settings.updated_by = operator.operator_id
            settings.updated_reason = reason
            settings.updated_at = datetime.now(timezone.utc)

            self.audit.record_event(
                tx,
                event_type="MODE_CHANGED",
                severity="WARNING",
                actor_type="USER",
                actor_id=operator.operator_id,
                policy_version=settings.policy_version,
                operating_mode=settings.operating_mode,
                details={"previous_mode": prev_mode, "new_mode": mode, "reason": reason},
            )
            return SystemStatusOut(
                kill_switch_active=settings.kill_switch_active,
                operating_mode=settings.operating_mode,  # type: ignore[arg-type]
                policy_version=settings.policy_version,
                db_healthy=True,
                updated_at=settings.updated_at,
            )

    def list_rules(self, db: Session) -> list[SecurityRuleOut]:
        """Return all configured security rules."""
        rows = db.execute(select(SecurityRule).order_by(SecurityRule.rule_code)).scalars().all()
        return [
            SecurityRuleOut(
                id=r.id,
                rule_code=r.rule_code,
                name=r.name,
                description=r.description,
                boundary=r.boundary,  # type: ignore[arg-type]
                target_tool=r.target_tool,
                pattern=r.pattern_or_expr,
                severity=r.severity,  # type: ignore[arg-type]
                mandatory_block=r.mandatory,
                score_weight=r.weight,
                enabled=r.enabled,
                version=r.version,
                updated_at=r.updated_at,
            )
            for r in rows
        ]

    def create_rule(
        self,
        db_engine: Engine,
        *,
        payload: SecurityRuleCreate,
        operator: AuthenticatedOperator,
    ) -> SecurityRuleOut:
        """Validate regex safety, persist new rule, and increment policy_version."""
        validate_regex_pattern(payload.pattern)

        with immediate_transaction(db_engine) as tx:
            existing = tx.execute(
                select(SecurityRule).where(SecurityRule.rule_code == payload.rule_code)
            ).scalar_one_or_none()
            if existing is not None:
                raise AegisAPIError(
                    status_code=409,
                    code="DUPLICATE_RESOURCE",
                    message=f"Rule code '{payload.rule_code}' already exists.",
                )

            now = datetime.now(timezone.utc)
            rule = SecurityRule(
                id=f"rule_{uuid4().hex[:12]}",
                rule_code=payload.rule_code,
                name=payload.name,
                description=payload.description,
                boundary=payload.boundary,
                target_tool=payload.target_tool,
                pattern_or_expr=payload.pattern,
                severity=payload.severity,
                mandatory=payload.mandatory_block,
                weight=payload.score_weight,
                enabled=payload.enabled,
                version=1,
                updated_at=now,
            )
            tx.add(rule)

            settings = self.get_system_settings(tx)
            settings.policy_version += 1
            settings.updated_by = operator.operator_id
            settings.updated_reason = f"Rule created: {payload.rule_code}"
            settings.updated_at = now

            self.audit.record_event(
                tx,
                event_type="RULE_CREATED",
                severity="INFO",
                actor_type="USER",
                actor_id=operator.operator_id,
                policy_version=settings.policy_version,
                operating_mode=settings.operating_mode,
                details={"rule_code": payload.rule_code, "mandatory": payload.mandatory_block},
            )
            return SecurityRuleOut(
                id=rule.id,
                rule_code=rule.rule_code,
                name=rule.name,
                description=rule.description,
                boundary=rule.boundary,  # type: ignore[arg-type]
                target_tool=rule.target_tool,
                pattern=rule.pattern_or_expr,
                severity=rule.severity,  # type: ignore[arg-type]
                mandatory_block=rule.mandatory,
                score_weight=rule.weight,
                enabled=rule.enabled,
                version=rule.version,
                updated_at=rule.updated_at,
            )

    def test_rule(self, *, pattern: str, sample_input: str) -> RuleTestResponse:
        """Dry-run a validated regex pattern against sample text."""
        compiled = validate_regex_pattern(pattern)
        matches = [m.group(0) for m in compiled.finditer(sample_input)][:20]
        return RuleTestResponse(matched=len(matches) > 0, matches=matches)

    def is_tool_permitted(self, db: Session, *, role_id: str, tool_name: str) -> bool:
        """Check whether the agent's role has explicit permission for tool_name."""
        perm = db.execute(
            select(ToolPermission).where(
                ToolPermission.role_id == role_id,
                ToolPermission.tool_name == tool_name,
            )
        ).scalar_one_or_none()
        return bool(perm and perm.allowed)

    def get_dashboard_stats(self, db: Session) -> DashboardStatsOut:
        """Aggregate 24h gateway telemetry, risk distribution, and top rules."""
        settings = self.get_system_settings(db)
        since = datetime.now(timezone.utc) - timedelta(hours=24)

        active_agents = int(
            db.execute(select(func.count(Agent.id)).where(Agent.is_active.is_(True))).scalar_one()
        )
        active_rules = int(
            db.execute(select(func.count(SecurityRule.id)).where(SecurityRule.enabled.is_(True))).scalar_one()
        )

        recent = db.execute(
            select(ToolRequest).where(ToolRequest.created_at >= since)
        ).scalars().all()

        total = len(recent)
        allowed = sum(1 for r in recent if r.decision == "ALLOW")
        confirmed = sum(1 for r in recent if r.decision == "CONFIRM")
        blocked = sum(1 for r in recent if r.decision == "BLOCK")
        shadow_logged = sum(1 for r in recent if r.status == "SHADOW_LOGGED")
        avg_latency = round(sum(r.latency_ms for r in recent) / total, 3) if total else 0.0

        risk_dist = {
            "low": sum(1 for r in recent if r.risk_level == "LOW"),
            "mid": sum(1 for r in recent if r.risk_level == "MID"),
            "high": sum(1 for r in recent if r.risk_level == "HIGH"),
            "critical": sum(1 for r in recent if r.risk_level == "CRITICAL"),
        }

        rule_counts: Counter[str] = Counter()
        for r in recent:
            for rule_id in json.loads(r.matched_rule_ids_json or "[]"):
                rule_counts[str(rule_id)] += 1

        top_rules = [
            {"rule_id": rid, "name": rid, "count": cnt}
            for rid, cnt in rule_counts.most_common(5)
        ]

        return DashboardStatsOut(
            system_status={
                "kill_switch_active": settings.kill_switch_active,
                "operating_mode": settings.operating_mode,
                "active_agents_count": active_agents,
                "active_rules_count": active_rules,
                "policy_version": settings.policy_version,
            },
            metrics_24h={
                "total_requests": total,
                "allowed_count": allowed,
                "confirmed_count": confirmed,
                "blocked_count": blocked,
                "shadow_logged_count": shadow_logged,
                "average_latency_ms": avg_latency,
            },
            risk_distribution=risk_dist,
            top_violating_rules=top_rules,
        )
