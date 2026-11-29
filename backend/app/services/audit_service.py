"""Append-only redacted audit telemetry service."""

import json
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.redaction import redact_mapping
from app.models import AuditEvent
from app.schemas.governance import AuditEventListResponse, AuditEventOut


class AuditService:
    """Manages immutable redacted security audit events."""

    def record_event(
        self,
        db: Session,
        *,
        event_type: str,
        severity: str,
        actor_type: str,
        actor_id: str,
        policy_version: int,
        operating_mode: str,
        details: dict[str, Any] | None = None,
        request_id: str | None = None,
        client_ip: str | None = None,
    ) -> AuditEvent:
        """Persist a redacted audit event inside the caller's transaction."""
        safe_details = redact_mapping(details or {})
        event = AuditEvent(
            id=f"aud_{uuid4().hex[:16]}",
            event_timestamp=datetime.now(timezone.utc),
            event_type=event_type,
            severity=severity,
            actor_type=actor_type,
            actor_id=actor_id,
            request_id=request_id,
            policy_version=policy_version,
            operating_mode=operating_mode,
            details_json=json.dumps(safe_details, ensure_ascii=False),
            client_ip=client_ip,
        )
        db.add(event)
        return event

    def list_events(
        self,
        db: Session,
        *,
        limit: int = 50,
        offset: int = 0,
        severity: str | None = None,
        event_type: str | None = None,
        request_id: str | None = None,
        actor_id: str | None = None,
    ) -> AuditEventListResponse:
        """Return paginated audit events ordered newest-first."""
        filters = []
        if severity:
            filters.append(AuditEvent.severity == severity.upper())
        if event_type:
            filters.append(AuditEvent.event_type == event_type)
        if request_id:
            filters.append(AuditEvent.request_id == request_id)
        if actor_id:
            filters.append(AuditEvent.actor_id == actor_id)

        count_stmt = select(func.count(AuditEvent.id)).where(*filters)
        total = int(db.execute(count_stmt).scalar_one())

        rows_stmt = (
            select(AuditEvent)
            .where(*filters)
            .order_by(AuditEvent.event_timestamp.desc())
            .limit(limit)
            .offset(offset)
        )
        rows = db.execute(rows_stmt).scalars().all()
        items = [
            AuditEventOut(
                id=row.id,
                event_timestamp=row.event_timestamp,
                event_type=row.event_type,
                severity=row.severity,  # type: ignore[arg-type]
                actor_type=row.actor_type,  # type: ignore[arg-type]
                actor_id=row.actor_id,
                request_id=row.request_id,
                policy_version=row.policy_version,
                operating_mode=row.operating_mode,  # type: ignore[arg-type]
                details=json.loads(row.details_json or "{}"),
                client_ip=row.client_ip,
            )
            for row in rows
        ]
        return AuditEventListResponse(items=items, total=total, limit=limit, offset=offset)
