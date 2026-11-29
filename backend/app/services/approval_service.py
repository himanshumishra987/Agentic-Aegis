"""Atomic human-in-the-loop approval service with TTL and policy revalidation."""

import json
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import Engine, select, update
from sqlalchemy.orm import Session, joinedload

from app.core.auth import AuthenticatedOperator
from app.core.database import immediate_transaction
from app.core.errors import AegisAPIError
from app.core.fingerprint import verify_request_fingerprint
from app.core.redaction import redact_text
from app.models import Agent, Approval, SecurityRule, ToolExecution, ToolRequest
from app.schemas.gateway import (
    ApprovalDecisionPayload,
    ApprovalDecisionResponse,
    PendingApprovalItem,
    PendingApprovalListResponse,
    ToolExecutionResult,
)
from app.services.audit_service import AuditService
from app.services.policy_service import PolicyService
from app.services.security_engine_client import SecurityEngineClient
from app.tools.executor import ProtectedToolExecutor


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class ApprovalService:
    """Manages pending approvals and atomic BEGIN IMMEDIATE decision execution."""

    def __init__(
        self,
        *,
        audit_service: AuditService | None = None,
        policy_service: PolicyService | None = None,
        engine_client: SecurityEngineClient | None = None,
    ) -> None:
        self.audit = audit_service or AuditService()
        self.policy = policy_service or PolicyService(self.audit)
        self.engine = engine_client or SecurityEngineClient()

    def list_pending(self, db: Session) -> PendingApprovalListResponse:
        """Return currently pending, unexpired approval items."""
        now = datetime.now(timezone.utc)
        rows = (
            db.execute(
                select(Approval)
                .options(joinedload(Approval.request))
                .where(Approval.status == "PENDING")
                .order_by(Approval.created_at.desc())
            )
            .scalars()
            .all()
        )
        items: list[PendingApprovalItem] = []
        for apr in rows:
            if _ensure_utc(apr.expires_at) <= now:
                continue
            req = apr.request
            agent = db.get(Agent, req.agent_id)
            items.append(
                PendingApprovalItem(
                    approval_id=apr.id,
                    request_id=req.id,
                    agent_id=req.agent_id,
                    agent_name=agent.name if agent else req.agent_id,
                    tool_name=req.tool_name or "",
                    arguments=json.loads(req.arguments_json or "{}"),
                    risk_score=req.risk_score,
                    risk_level=req.risk_level,  # type: ignore[arg-type]
                    fingerprint=apr.request_fingerprint,
                    reasons=json.loads(req.reasons_json or "[]"),
                    expires_at=apr.expires_at,
                    created_at=apr.created_at,
                )
            )
        return PendingApprovalListResponse(items=items, total=len(items))

    def process_decision(
        self,
        db_engine: Engine,
        *,
        request_id: str,
        payload: ApprovalDecisionPayload,
        operator: AuthenticatedOperator,
        executor: ProtectedToolExecutor,
    ) -> ApprovalDecisionResponse:
        """Atomically consume a PENDING approval, revalidate policy, and execute once if approved."""
        now = datetime.now(timezone.utc)
        post_commit_error: AegisAPIError | None = None
        response_obj: ApprovalDecisionResponse | None = None

        with immediate_transaction(db_engine) as tx:
            settings = self.policy.get_system_settings(tx)
            if settings.kill_switch_active:
                raise AegisAPIError(
                    status_code=503,
                    code="KILL_SWITCH_ACTIVE",
                    message="Global emergency kill switch is engaged. Approval execution halted.",
                )

            apr = tx.execute(
                select(Approval).where(Approval.request_id == request_id)
            ).scalar_one_or_none()
            if apr is None:
                raise AegisAPIError(
                    status_code=404,
                    code="NOT_FOUND",
                    message=f"Approval for request '{request_id}' not found.",
                )

            req = tx.get(ToolRequest, request_id)
            if req is None:
                raise AegisAPIError(
                    status_code=404,
                    code="NOT_FOUND",
                    message=f"Request '{request_id}' not found.",
                )

            if apr.status != "PENDING":
                raise AegisAPIError(
                    status_code=409,
                    code="APPROVAL_ALREADY_DECIDED",
                    message=f"Approval is already in terminal state '{apr.status}'.",
                )

            # TTL expiry check (timeout is never approval)
            if _ensure_utc(apr.expires_at) <= now:
                apr.status = "EXPIRED"
                apr.decision_reason = "Approval TTL expired"
                apr.decided_at = now
                req.status = "EXPIRED"
                self.audit.record_event(
                    tx,
                    event_type="APPROVAL_EXPIRED",
                    severity="WARNING",
                    actor_type="SYSTEM",
                    actor_id=operator.operator_id,
                    request_id=req.id,
                    policy_version=settings.policy_version,
                    operating_mode=settings.operating_mode,
                    details={"approval_id": apr.id},
                )
                post_commit_error = AegisAPIError(
                    status_code=409,
                    code="APPROVAL_EXPIRED",
                    message="Approval request has expired and cannot be executed.",
                )
            else:
                target_status = "APPROVED" if payload.decision == "APPROVE" else "REJECTED"
                upd = tx.execute(
                    update(Approval)
                    .where(Approval.id == apr.id, Approval.status == "PENDING")
                    .values(
                        status=target_status,
                        decided_by=operator.operator_id,
                        decision_reason=payload.reason,
                        decided_at=now,
                    )
                )
                if upd.rowcount != 1:
                    raise AegisAPIError(
                        status_code=409,
                        code="APPROVAL_ALREADY_DECIDED",
                        message="Approval was concurrently consumed by another operator.",
                    )

                if payload.decision == "REJECT":
                    req.status = "REJECTED"
                    self.audit.record_event(
                        tx,
                        event_type="APPROVAL_REJECTED",
                        severity="INFO",
                        actor_type="USER",
                        actor_id=operator.operator_id,
                        request_id=req.id,
                        policy_version=settings.policy_version,
                        operating_mode=settings.operating_mode,
                        details={"approval_id": apr.id, "reason": payload.reason},
                    )
                    response_obj = ApprovalDecisionResponse(
                        request_id=req.id,
                        approval_id=apr.id,
                        status="REJECTED",
                        execution_result=None,
                        decided_at=now,
                        decided_by=operator.operator_id,
                    )
                else:
                    # Revalidate fingerprint, agent state, RBAC, and current policy
                    args = json.loads(req.arguments_json or "{}")
                    fp_valid = verify_request_fingerprint(
                        apr.request_fingerprint,
                        agent_id=req.agent_id,
                        session_id=req.session_id,
                        tool_name=req.tool_name or "",
                        arguments=args,
                        policy_version=req.policy_version,
                    )
                    agent = tx.execute(
                        select(Agent).options(joinedload(Agent.role)).where(Agent.id == req.agent_id)
                    ).scalar_one_or_none()

                    active_rules = tx.execute(
                        select(SecurityRule).where(SecurityRule.enabled.is_(True))
                    ).scalars().all()
                    tool_permitted = bool(
                        agent
                        and agent.is_active
                        and self.policy.is_tool_permitted(
                            tx, role_id=agent.role_id, tool_name=req.tool_name or ""
                        )
                    )
                    allowed_tools = (
                        tuple(p.tool_name for p in agent.role.tool_permissions if p.allowed)
                        if agent and agent.role
                        else ()
                    )

                    reval = self.engine.evaluate(
                        request_id=req.id,
                        boundary="EGRESS",
                        agent_id=req.agent_id,
                        claimed_agent_id=None,
                        agent_name=agent.name if agent else req.agent_id,
                        role_name=agent.role.name if agent and agent.role else "unknown",
                        allowed_tools=allowed_tools,
                        is_active=bool(agent and agent.is_active),
                        session_id=req.session_id,
                        conversation_history=[],
                        prompt_text=req.prompt_context,
                        untrusted_data=req.retrieved_context,
                        tool_name=req.tool_name,
                        tool_arguments=args,
                        rules=list(active_rules),
                        policy_version=settings.policy_version,
                        operating_mode=settings.operating_mode,
                        tool_permitted=tool_permitted,
                    )

                    if not fp_valid or reval.decision == "BLOCK" or reval.mandatory_violation:
                        apr.status = "BLOCKED"
                        req.status = "BLOCKED"
                        self.audit.record_event(
                            tx,
                            event_type="APPROVAL_REVALIDATION_FAILED",
                            severity="CRITICAL",
                            actor_type="USER",
                            actor_id=operator.operator_id,
                            request_id=req.id,
                            policy_version=settings.policy_version,
                            operating_mode=settings.operating_mode,
                            details={
                                "approval_id": apr.id,
                                "fingerprint_valid": fp_valid,
                                "revalidation_decision": reval.decision,
                            },
                        )
                        post_commit_error = AegisAPIError(
                            status_code=409,
                            code="POLICY_REVALIDATION_BLOCKED",
                            message="Request failed policy or fingerprint revalidation and was blocked.",
                        )
                    elif settings.operating_mode == "SHADOW":
                        req.status = "SHADOW_LOGGED"
                        sim_res = ToolExecutionResult(
                            status="SHADOW_SIMULATED",
                            data={"simulated_bypass": True, "approved_in_shadow": True},
                            duration_ms=0.0,
                        )
                        tx.add(
                            ToolExecution(
                                id=f"exe_{uuid4().hex[:14]}",
                                request_id=req.id,
                                attempt_number=1,
                                tool_name=req.tool_name or "",
                                status="SHADOW_SIMULATED",
                                output_summary=json.dumps(sim_res.data),
                                output_scan_decision="ALLOW",
                                duration_ms=0.0,
                                executed_at=now,
                            )
                        )
                        self.audit.record_event(
                            tx,
                            event_type="APPROVAL_GRANTED",
                            severity="INFO",
                            actor_type="USER",
                            actor_id=operator.operator_id,
                            request_id=req.id,
                            policy_version=settings.policy_version,
                            operating_mode=settings.operating_mode,
                            details={"approval_id": apr.id, "shadow_simulated": True},
                        )
                        response_obj = ApprovalDecisionResponse(
                            request_id=req.id,
                            approval_id=apr.id,
                            status="APPROVED",
                            execution_result=sim_res,
                            decided_at=now,
                            decided_by=operator.operator_id,
                        )
                    else:
                        exec_raw = executor.execute_tool(req.tool_name or "", args)
                        exec_result = ToolExecutionResult(
                            status="SUCCESS",
                            data=exec_raw["data"],
                            duration_ms=exec_raw["duration_ms"],
                        )
                        output_text = json.dumps(exec_raw["data"], ensure_ascii=False)
                        out_scan = self.engine.evaluate(
                            request_id=req.id,
                            boundary="INDIRECT_DATA",
                            agent_id=req.agent_id,
                            claimed_agent_id=None,
                            agent_name=agent.name if agent else req.agent_id,
                            role_name=agent.role.name if agent and agent.role else "unknown",
                            allowed_tools=allowed_tools,
                            is_active=True,
                            session_id=req.session_id,
                            conversation_history=[],
                            prompt_text=None,
                            untrusted_data=output_text,
                            tool_name=req.tool_name,
                            tool_arguments={},
                            rules=list(active_rules),
                            policy_version=settings.policy_version,
                            operating_mode=settings.operating_mode,
                            tool_permitted=True,
                        )

                        if out_scan.decision in ("BLOCK", "CONFIRM"):
                            apr.status = "BLOCKED"
                            req.status = "BLOCKED"
                            self.audit.record_event(
                                tx,
                                event_type="INDIRECT_OUTPUT_FLAGGED",
                                severity="CRITICAL",
                                actor_type="SYSTEM",
                                actor_id=req.agent_id,
                                request_id=req.id,
                                policy_version=settings.policy_version,
                                operating_mode=settings.operating_mode,
                                details={"matched_rule_ids": out_scan.matched_rule_ids},
                            )
                            response_obj = ApprovalDecisionResponse(
                                request_id=req.id,
                                approval_id=apr.id,
                                status="BLOCKED",
                                execution_result=None,
                                decided_at=now,
                                decided_by=operator.operator_id,
                            )
                        else:
                            req.status = "APPROVED"
                            tx.add(
                                ToolExecution(
                                    id=f"exe_{uuid4().hex[:14]}",
                                    request_id=req.id,
                                    attempt_number=1,
                                    tool_name=req.tool_name or "",
                                    status="SUCCESS",
                                    output_summary=redact_text(output_text[:500]),
                                    output_scan_decision=out_scan.decision,
                                    duration_ms=exec_result.duration_ms,
                                    executed_at=now,
                                )
                            )
                            self.audit.record_event(
                                tx,
                                event_type="APPROVAL_GRANTED",
                                severity="INFO",
                                actor_type="USER",
                                actor_id=operator.operator_id,
                                request_id=req.id,
                                policy_version=settings.policy_version,
                                operating_mode=settings.operating_mode,
                                details={"approval_id": apr.id, "reason": payload.reason},
                            )
                            self.audit.record_event(
                                tx,
                                event_type="TOOL_EXECUTED",
                                severity="INFO",
                                actor_type="AGENT",
                                actor_id=req.agent_id,
                                request_id=req.id,
                                policy_version=settings.policy_version,
                                operating_mode=settings.operating_mode,
                                details={"tool_name": req.tool_name, "via_approval": apr.id},
                            )
                            response_obj = ApprovalDecisionResponse(
                                request_id=req.id,
                                approval_id=apr.id,
                                status="APPROVED",
                                execution_result=exec_result,
                                decided_at=now,
                                decided_by=operator.operator_id,
                            )

        if post_commit_error is not None:
            raise post_commit_error
        assert response_obj is not None
        return response_obj
