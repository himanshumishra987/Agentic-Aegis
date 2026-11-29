"""Security policy rule ORM model."""

from datetime import datetime, timezone

from sqlalchemy import Boolean, CheckConstraint, DateTime, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SecurityRule(Base):
    """Declarative firewall policy rule evaluated by the security engine."""

    __tablename__ = "security_rules"
    __table_args__ = (
        CheckConstraint(
            "boundary IS NULL OR boundary IN ('INGRESS', 'EGRESS', 'MEMORY', 'INDIRECT_DATA')",
            name="security_rule_boundary",
        ),
        CheckConstraint("severity IN ('LOW', 'MID', 'HIGH', 'CRITICAL')", name="security_rule_severity"),
        CheckConstraint("weight >= 0 AND weight <= 100", name="security_rule_weight"),
        Index("ix_security_rules_enabled", "enabled"),
        Index("ix_security_rules_boundary", "boundary"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    rule_code: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    boundary: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_tool: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pattern_or_expr: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    mandatory: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    weight: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )
