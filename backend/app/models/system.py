"""Singleton system_settings ORM model."""

from datetime import datetime, timezone

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SystemSettings(Base):
    """Singleton row (id=1) persisting kill switch, mode, and policy version."""

    __tablename__ = "system_settings"
    __table_args__ = (
        CheckConstraint("id = 1", name="system_settings_singleton"),
        CheckConstraint("operating_mode IN ('ENFORCE', 'SHADOW')", name="system_settings_mode"),
        CheckConstraint("policy_version >= 1", name="system_settings_policy_version"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    kill_switch_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    operating_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="ENFORCE")
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_by: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("dashboard_users.id", ondelete="SET NULL"), nullable=True
    )
    updated_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )
