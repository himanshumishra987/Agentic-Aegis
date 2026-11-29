"""Request, Approval, and ToolExecution ORM models."""

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ToolRequest(Base):
    """Evaluated agent request persisted for governance, approvals, and forensics."""

    __tablename__ = "requests"
    __table_args__ = (
        CheckConstraint(
            "boundary IN ('INGRESS', 'EGRESS', 'MEMORY', 'INDIRECT_DATA')",
            name="request_boundary",
        ),
        CheckConstraint("risk_score >= 0 AND risk_score <= 100", name="request_risk_score"),
        CheckConstraint("risk_level IN ('LOW', 'MID', 'HIGH', 'CRITICAL')", name="request_risk_level"),
        CheckConstraint("decision IN ('ALLOW', 'CONFIRM', 'BLOCK')", name="request_decision"),
        CheckConstraint("operating_mode IN ('ENFORCE', 'SHADOW')", name="request_operating_mode"),
        CheckConstraint(
            "status IN ('EXECUTED', 'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'BLOCKED', 'EXPIRED', 'SHADOW_LOGGED')",
            name="request_status",
        ),
        Index("ix_requests_agent_id", "agent_id"),
        Index("ix_requests_session_id", "session_id"),
        Index("ix_requests_status", "status"),
        Index("ix_requests_created_at", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("agents.id", ondelete="RESTRICT"), nullable=False
    )
    session_id: Mapped[str] = mapped_column(String(128), nullable=False)
    boundary: Mapped[str] = mapped_column(String(32), nullable=False)
    tool_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    arguments_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    prompt_context: Mapped[str | None] = mapped_column(Text, nullable=True)
    retrieved_context: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), nullable=False)
    decision: Mapped[str] = mapped_column(String(16), nullable=False)
    mandatory_violation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    operating_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    request_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    reasons_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    indicators_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    score_breakdown_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    matched_rule_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    approval: Mapped["Approval | None"] = relationship(back_populates="request", uselist=False)
    executions: Mapped[list["ToolExecution"]] = relationship(back_populates="request")


class Approval(Base):
    """Human-in-the-loop approval record bound to a CONFIRM request."""

    __tablename__ = "approvals"
    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'BLOCKED')",
            name="approval_status",
        ),
        Index("ix_approvals_status_expires_at", "status", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    request_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("requests.id", ondelete="RESTRICT"), unique=True, nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    request_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_by: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("dashboard_users.id", ondelete="RESTRICT"), nullable=True
    )
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    request: Mapped["ToolRequest"] = relationship(back_populates="approval")


class ToolExecution(Base):
    """Protected mock tool execution attempt record."""

    __tablename__ = "tool_executions"
    __table_args__ = (
        UniqueConstraint("request_id", "attempt_number", name="uq_tool_executions_req_attempt"),
        CheckConstraint("attempt_number >= 1", name="tool_execution_attempt_number"),
        CheckConstraint(
            "status IN ('SUCCESS', 'RUNTIME_ERROR', 'TIMEOUT', 'SHADOW_SIMULATED')",
            name="tool_execution_status",
        ),
        CheckConstraint(
            "output_scan_decision IS NULL OR output_scan_decision IN ('ALLOW', 'CONFIRM', 'BLOCK')",
            name="tool_execution_output_scan",
        ),
        Index(
            "uq_tool_executions_single_success",
            "request_id",
            unique=True,
            sqlite_where=text("status IN ('SUCCESS', 'SHADOW_SIMULATED')"),
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    request_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("requests.id", ondelete="RESTRICT"), nullable=False
    )
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    output_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    output_scan_decision: Mapped[str | None] = mapped_column(String(16), nullable=True)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    request: Mapped["ToolRequest"] = relationship(back_populates="executions")
