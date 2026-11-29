"""Agent, role, credential, and tool permission ORM models."""

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Role(Base):
    """RBAC role assigned to autonomous agents."""

    __tablename__ = "roles"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    agents: Mapped[list["Agent"]] = relationship(back_populates="role")
    tool_permissions: Mapped[list["ToolPermission"]] = relationship(
        back_populates="role", cascade="all, delete-orphan"
    )


class Agent(Base):
    """Registered autonomous AI agent identity."""

    __tablename__ = "agents"
    __table_args__ = (
        CheckConstraint("trust_tier IN ('STANDARD', 'RESTRICTED')", name="agent_trust_tier"),
        Index("ix_agents_role_id", "role_id"),
        Index("ix_agents_is_active", "is_active"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    role_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False
    )
    trust_tier: Mapped[str] = mapped_column(String(16), nullable=False, default="STANDARD")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    role: Mapped["Role"] = relationship(back_populates="agents")
    credentials: Mapped[list["AgentCredential"]] = relationship(
        back_populates="agent", cascade="all, delete-orphan"
    )


class AgentCredential(Base):
    """Hashed Bearer token credential belonging to an agent."""

    __tablename__ = "agent_credentials"
    __table_args__ = (Index("ix_agent_credentials_agent_id", "agent_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    agent_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    label: Mapped[str] = mapped_column(String(128), nullable=False, default="default")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    agent: Mapped["Agent"] = relationship(back_populates="credentials")


class ToolPermission(Base):
    """Per-role permission for invoking a specific mock tool."""

    __tablename__ = "tool_permissions"
    __table_args__ = (
        UniqueConstraint("role_id", "tool_name", name="uq_tool_permissions_role_tool"),
        CheckConstraint(
            "max_risk_auto_allow >= 0 AND max_risk_auto_allow <= 100",
            name="tool_permission_max_risk",
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    role_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("roles.id", ondelete="CASCADE"), nullable=False
    )
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    allowed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    max_risk_auto_allow: Mapped[int] = mapped_column(Integer, nullable=False, default=29)

    role: Mapped["Role"] = relationship(back_populates="tool_permissions")
