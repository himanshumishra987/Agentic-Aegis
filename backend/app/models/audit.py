"""Append-only audit event ORM model."""

from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AuditEvent(Base):
    """Immutable redacted telemetry and security decision log entry."""

    __tablename__ = "audit_events"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('INFO', 'WARNING', 'ERROR', 'CRITICAL')",
            name="audit_event_severity",
        ),
        CheckConstraint("actor_type IN ('AGENT', 'USER', 'SYSTEM')", name="audit_event_actor_type"),
        CheckConstraint("operating_mode IN ('ENFORCE', 'SHADOW')", name="audit_event_operating_mode"),
        Index("ix_audit_events_timestamp", "event_timestamp"),
        Index("ix_audit_events_event_type", "event_type"),
        Index("ix_audit_events_severity", "severity"),
        Index("ix_audit_events_request_id", "request_id"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_type: Mapped[str] = mapped_column(String(16), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False)
    request_id: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("requests.id", ondelete="SET NULL"), nullable=True
    )
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    operating_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="ENFORCE")
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
