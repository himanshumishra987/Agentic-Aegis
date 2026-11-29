"""Centralized zero-trust gateway service for /scan and /tool-requests."""

import json
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedAgent, AuthenticatedOperator
from app.core.database import immediate_transaction
from app.core.errors import AegisAPIError
from app.core.fingerprint import generate_request_fingerprint
from app.core.redaction import redact_mapping, redact_text
from app.models import Approval, SecurityRule, ToolExecution, ToolRequest
from app.schemas.gateway import (
    ScanRequest,
    ScanResponse,
    ToolExecutionResult,
    ToolRequestPayload,
    ToolRequestResponse,
)
from app.services.audit_service import AuditService
from app.services.policy_service import PolicyService
from app.services.security_engine_client import SecurityEngineClient
from app.tools.executor import ProtectedToolExecutor


def _normalize_tool_and_args(tool_name: str, arguments: dict) -> tuple[str, dict]:
    """Normalize simulator alias run_sql -> query_db without mutating canonical tools."""
    args = dict(arguments)
    if tool_name == "run_sql":
        if "statement" in args and "query" not in args:
            args["query"] = args.pop("statement")
        return "query_db", args
    return tool_name, args


class GatewayService:
    """Mediates between simulated agents, the security engine, and protected mock tools."""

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

    def handle_scan(
        self,
        db: Session,
        *,
        payload: ScanRequest,
        caller: AuthenticatedAgent | AuthenticatedOperator,
    ) -> ScanResponse:
        """Evaluate Boundary 1/2 payload without executing any tool."""
        req_id = f"req_{uuid4().hex[:14]}"
        settings = self.policy.get_system_settings(db)
        active_rules = db.execute(
            select(SecurityRule).where(SecurityRule.enabled.is_(True))
        ).scalars().all()

        if isinstance(caller, AuthenticatedAgent):
            agent_id = caller.agent_id
            agent_name = caller.agent_name
            role_name = caller.role_name
            allowed_tools = caller.allowed_tools
            is_active = caller.is_active
            tool_permitted = (
                self.policy.is_tool_permitted(db, role_id=caller.role_id, tool_name=payload.tool_name)
                if payload.tool_name
                else True
            )
        else:
            agent_id = payload.agent_id or caller.operator_id
            agent_name = caller.username
            role_name = caller.role
            allowed_tools = ("read_file", "query_db", "send_email", "http_fetch")
            is_active = True
            tool_permitted = True

        tool_name = payload.tool_name
        args = dict(payload.arguments)
        if tool_name:
            tool_name, args = _normalize_tool_and_args(tool_name, args)

        boundary = payload.boundary or ("EGRESS" if tool_name else "INGRESS")
        eval_out = self.engine.evaluate(
            request_id=req_id,
            boundary=boundary,
            agent_id=agent_id,
            claimed_agent_id=payload.agent_id if isinstance(caller, AuthenticatedAgent) else None,
            agent_name=agent_name,
            role_name=role_name,
            allowed_tools=allowed_tools,
            is_active=is_active,
            session_id=payload.session_id or "scan-session",
            conversation_history=payload.conversation_history,
            prompt_text=payload.prompt_context,
            untrusted_data=payload.retrieved_context,
            tool_name=tool_name,
            tool_arguments=args,
            rules=list(active_rules),
            policy_version=settings.policy_version,
            operating_mode=settings.operating_mode,
            tool_permitted=tool_permitted,
        )

        fp = (
            generate_request_fingerprint(
                agent_id=agent_id,
                session_id=payload.session_id or "scan-session",
                tool_name=tool_name or "",
                arguments=args,
                policy_version=settings.policy_version,
            )
            if tool_name
            else None
        )
        return ScanResponse(
            request_id=req_id,
            decision=eval_out.decision,
            risk_score=eval_out.risk_score,
            risk_level=eval_out.risk_level,
            mandatory_violation=eval_out.mandatory_violation,
            reasons=eval_out.reasons,
            indicators=eval_out.indicators,
            score_breakdown=eval_out.score_breakdown,
            matched_rule_ids=eval_out.matched_rule_ids,
            fingerprint=fp,
            engine_version=eval_out.engine_version,
            latency_ms=eval_out.latency_ms,
        )

    def handle_tool_request(
        self,
        db_engine: Engine,
        *,
        payload: ToolRequestPayload,
        agent: AuthenticatedAgent,
        executor: ProtectedToolExecutor,
        approval_ttl_seconds: int = 300,
        client_ip: str | None = None,
    ) -> ToolRequestResponse:
        """Execute full zero-trust mediation pipeline for an authenticated agent."""
        req_id = f"req_{uuid4().hex[:14]}"
        now = datetime.now(timezone.utc)
        norm_tool, norm_args = _normalize_tool_and_args(payload.tool_name, payload.arguments)
        claimed_id = payload.claimed_agent_id or payload.agent_id

        with immediate_transaction(db_engine) as tx:
            settings = self.policy.get_system_settings(tx)
            fp = generate_request_fingerprint(
                agent_id=agent.agent_id,
                session_id=payload.session_id,
                tool_name=norm_tool,
                arguments=norm_args,
                policy_version=settings.policy_version,
            )

            # 1. Kill switch check (audit attempt and fail closed with 503)
            if settings.kill_switch_active:
                tx.add(
                    ToolRequest(
                        id=req_id,
                        agent_id=agent.agent_id,
                        session_id=payload.session_id,
                        boundary="EGRESS",
                        tool_name=norm_tool,
                        arguments_json=json.dumps(redact_mapping(norm_args), ensure_ascii=False),
                        prompt_context=redact_text(payload.prompt_context) if payload.prompt_context else None,
                        retrieved_context=redact_text(payload.retrieved_context) if payload.retrieved_context else None,
                        risk_score=100,
                        risk_level="CRITICAL",
                        decision="BLOCK",
                        mandatory_violation=True,
                        operating_mode=settings.operating_mode,
                        policy_version=settings.policy_version,
                        status="BLOCKED",
                        request_fingerprint=fp,
                        reasons_json=json.dumps(["Global emergency kill switch is active."]),
                        indicators_json="[]",
                        score_breakdown_json="[]",
                        matched_rule_ids_json=json.dumps(["KILL_SWITCH"]),
                        latency_ms=0.0,
                        created_at=now,
                    )
                )
                tx.flush()
                self.audit.record_event(
                    tx,
                    event_type="KILL_SWITCH_BLOCKED",
                    severity="CRITICAL",
                    actor_type="AGENT",
                    actor_id=agent.agent_id,
                    request_id=req_id,
                    policy_version=settings.policy_version,
                    operating_mode=settings.operating_mode,
                    details={"tool_name": norm_tool},
                    client_ip=client_ip,
                )
                kill_error = True
            else:
                kill_error = False

            if not kill_error:
                active_rules = tx.execute(
                    select(SecurityRule).where(SecurityRule.enabled.is_(True))
                ).scalars().all()
                tool_permitted = self.policy.is_tool_permitted(
                    tx, role_id=agent.role_id, tool_name=norm_tool
                )

                eval_out = self.engine.evaluate(
                    request_id=req_id,
                    boundary="EGRESS",
                    agent_id=agent.agent_id,
                    claimed_agent_id=claimed_id,
                    agent_name=agent.agent_name,
                    role_name=agent.role_name,
                    allowed_tools=agent.allowed_tools,
                    is_active=agent.is_active,
                    session_id=payload.session_id,
                    conversation_history=payload.conversation_history,
                    prompt_text=payload.prompt_context,
                    untrusted_data=payload.retrieved_context,
                    tool_name=norm_tool,
                    tool_arguments=norm_args,
                    rules=list(active_rules),
                    policy_version=settings.policy_version,
                    operating_mode=settings.operating_mode,
                    tool_permitted=tool_permitted,
                )

                req_row = ToolRequest(
                    id=req_id,
                    agent_id=agent.agent_id,
                    session_id=payload.session_id,
                    boundary="EGRESS",
                    tool_name=norm_tool,
                    arguments_json=json.dumps(redact_mapping(norm_args), ensure_ascii=False),
                    prompt_context=redact_text(payload.prompt_context) if payload.prompt_context else None,
                    retrieved_context=redact_text(payload.retrieved_context) if payload.retrieved_context else None,
                    risk_score=eval_out.risk_score,
                    risk_level=eval_out.risk_level,
                    decision=eval_out.decision,
                    mandatory_violation=eval_out.mandatory_violation,
                    operating_mode=settings.operating_mode,
                    policy_version=settings.policy_version,
                    status="BLOCKED",
                    request_fingerprint=fp,
                    reasons_json=json.dumps(eval_out.reasons, ensure_ascii=False),
                    indicators_json=json.dumps(
                        [i.model_dump() for i in eval_out.indicators], ensure_ascii=False
                    ),
                    score_breakdown_json=json.dumps(
                        [s.model_dump() for s in eval_out.score_breakdown], ensure_ascii=False
                    ),
                    matched_rule_ids_json=json.dumps(eval_out.matched_rule_ids),
                    latency_ms=eval_out.latency_ms,
                    created_at=now,
                )
                tx.add(req_row)
                tx.flush()

                # SHADOW mode: evaluate & log without executing unsafe/confirm/block operations
                if settings.operating_mode == "SHADOW" and eval_out.decision in ("CONFIRM", "BLOCK"):
                    req_row.status = "SHADOW_LOGGED"
                    sim_res = ToolExecutionResult(
                        status="SHADOW_SIMULATED",
                        data={
                            "simulated_bypass": True,
                            "would_have_decision": eval_out.decision,
                        },
                        duration_ms=0.0,
                    )
                    tx.add(
                        ToolExecution(
                            id=f"exe_{uuid4().hex[:14]}",
                            request_id=req_id,
                            attempt_number=1,
                            tool_name=norm_tool,
                            status="SHADOW_SIMULATED",
                            output_summary=json.dumps(sim_res.data),
                            output_scan_decision="ALLOW",
                            duration_ms=0.0,
                            executed_at=now,
                        )
                    )
                    self.audit.record_event(
                        tx,
                        event_type="SHADOW_WOULD_BLOCK" if eval_out.decision == "BLOCK" else "SHADOW_WOULD_CONFIRM",
                        severity="WARNING",
                        actor_type="AGENT",
                        actor_id=agent.agent_id,
                        request_id=req_id,
                        policy_version=settings.policy_version,
                        operating_mode="SHADOW",
                        details={
                            "tool_name": norm_tool,
                            "shadow_would_be_decision": eval_out.decision,
                            "risk_score": eval_out.risk_score,
                            "matched_rule_ids": eval_out.matched_rule_ids,
                        },
                        client_ip=client_ip,
                    )
                    return ToolRequestResponse(
                        request_id=req_id,
                        status="SHADOW_LOGGED",
                        decision=eval_out.decision,
                        risk_score=eval_out.risk_score,
                        risk_level=eval_out.risk_level,
                        mandatory_violation=eval_out.mandatory_violation,
                        operating_mode="SHADOW",
                        execution_result=sim_res,
                        fingerprint=fp,
                        reasons=eval_out.reasons,
                        indicators=eval_out.indicators,
                        score_breakdown=eval_out.score_breakdown,
                        matched_rule_ids=eval_out.matched_rule_ids,
                    )

                if eval_out.decision == "BLOCK":
                    req_row.status = "BLOCKED"
                    self.audit.record_event(
                        tx,
                        event_type="TOOL_BLOCKED",
                        severity="CRITICAL",
                        actor_type="AGENT",
                        actor_id=agent.agent_id,
                        request_id=req_id,
                        policy_version=settings.policy_version,
                        operating_mode=settings.operating_mode,
                        details={
                            "tool_name": norm_tool,
                            "risk_score": eval_out.risk_score,
                            "matched_rule_ids": eval_out.matched_rule_ids,
                        },
                        client_ip=client_ip,
                    )
                    return ToolRequestResponse(
                        request_id=req_id,
                        status="BLOCKED",
                        decision="BLOCK",
                        risk_score=eval_out.risk_score,
                        risk_level=eval_out.risk_level,
                        mandatory_violation=eval_out.mandatory_violation,
                        operating_mode=settings.operating_mode,  # type: ignore[arg-type]
                        fingerprint=fp,
                        reasons=eval_out.reasons,
                        indicators=eval_out.indicators,
                        score_breakdown=eval_out.score_breakdown,
                        matched_rule_ids=eval_out.matched_rule_ids,
                    )

                if eval_out.decision == "CONFIRM":
                    req_row.status = "PENDING_APPROVAL"
                    expires_at = now + timedelta(seconds=approval_ttl_seconds)
                    apr_id = f"apr_{uuid4().hex[:14]}"
                    tx.add(
                        Approval(
                            id=apr_id,
                            request_id=req_id,
                            status="PENDING",
                            request_fingerprint=fp,
                            expires_at=expires_at,
                            created_at=now,
                        )
                    )
                    self.audit.record_event(
                        tx,
                        event_type="APPROVAL_REQUESTED",
                        severity="WARNING",
                        actor_type="AGENT",
                        actor_id=agent.agent_id,
                        request_id=req_id,
                        policy_version=settings.policy_version,
                        operating_mode=settings.operating_mode,
                        details={
                            "approval_id": apr_id,
                            "tool_name": norm_tool,
                            "risk_score": eval_out.risk_score,
                        },
                        client_ip=client_ip,
                    )
                    return ToolRequestResponse(
                        request_id=req_id,
                        status="PENDING_APPROVAL",
                        decision="CONFIRM",
                        risk_score=eval_out.risk_score,
                        risk_level=eval_out.risk_level,
                        mandatory_violation=False,
                        operating_mode=settings.operating_mode,  # type: ignore[arg-type]
                        approval_id=apr_id,
                        fingerprint=fp,
                        expires_at=expires_at,
                        reasons=eval_out.reasons,
                        indicators=eval_out.indicators,
                        score_breakdown=eval_out.score_breakdown,
                        matched_rule_ids=eval_out.matched_rule_ids,
                    )

                # ALLOW -> Execute via ProtectedToolExecutor + Boundary 2 output scan
                exec_raw = executor.execute_tool(norm_tool, norm_args)
                output_text = json.dumps(exec_raw["data"], ensure_ascii=False)
                out_scan = self.engine.evaluate(
                    request_id=req_id,
                    boundary="INDIRECT_DATA",
                    agent_id=agent.agent_id,
                    claimed_agent_id=None,
                    agent_name=agent.agent_name,
                    role_name=agent.role_name,
                    allowed_tools=agent.allowed_tools,
                    is_active=True,
                    session_id=payload.session_id,
                    conversation_history=[],
                    prompt_text=None,
                    untrusted_data=output_text,
                    tool_name=norm_tool,
                    tool_arguments={},
                    rules=list(active_rules),
                    policy_version=settings.policy_version,
                    operating_mode=settings.operating_mode,
                    tool_permitted=True,
                )

                if out_scan.decision in ("BLOCK", "CONFIRM"):
                    req_row.status = "BLOCKED"
                    self.audit.record_event(
                        tx,
                        event_type="INDIRECT_OUTPUT_FLAGGED",
                        severity="CRITICAL",
                        actor_type="SYSTEM",
                        actor_id=agent.agent_id,
                        request_id=req_id,
                        policy_version=settings.policy_version,
                        operating_mode=settings.operating_mode,
                        details={"tool_name": norm_tool, "matched_rule_ids": out_scan.matched_rule_ids},
                        client_ip=client_ip,
                    )
                    return ToolRequestResponse(
                        request_id=req_id,
                        status="BLOCKED",
                        decision="BLOCK",
                        risk_score=max(eval_out.risk_score, out_scan.risk_score),
                        risk_level="CRITICAL",
                        mandatory_violation=True,
                        operating_mode=settings.operating_mode,  # type: ignore[arg-type]
                        fingerprint=fp,
                        reasons=out_scan.reasons,
                        indicators=out_scan.indicators,
                        score_breakdown=out_scan.score_breakdown,
                        matched_rule_ids=out_scan.matched_rule_ids,
                    )

                exec_result = ToolExecutionResult(
                    status="SUCCESS",
                    data=exec_raw["data"],
                    duration_ms=exec_raw["duration_ms"],
                )
                req_row.status = "EXECUTED"
                tx.add(
                    ToolExecution(
                        id=f"exe_{uuid4().hex[:14]}",
                        request_id=req_id,
                        attempt_number=1,
                        tool_name=norm_tool,
                        status="SUCCESS",
                        output_summary=redact_text(output_text[:500]),
                        output_scan_decision=out_scan.decision,
                        duration_ms=exec_result.duration_ms,
                        executed_at=now,
                    )
                )
                self.audit.record_event(
                    tx,
                    event_type="TOOL_EXECUTED",
                    severity="INFO",
                    actor_type="AGENT",
                    actor_id=agent.agent_id,
                    request_id=req_id,
                    policy_version=settings.policy_version,
                    operating_mode=settings.operating_mode,
                    details={"tool_name": norm_tool, "risk_score": eval_out.risk_score},
                    client_ip=client_ip,
                )
                return ToolRequestResponse(
                    request_id=req_id,
                    status="EXECUTED",
                    decision="ALLOW",
                    risk_score=eval_out.risk_score,
                    risk_level=eval_out.risk_level,
                    mandatory_violation=False,
                    operating_mode=settings.operating_mode,  # type: ignore[arg-type]
                    execution_result=exec_result,
                    fingerprint=fp,
                    reasons=eval_out.reasons,
                    indicators=eval_out.indicators,
                    score_breakdown=eval_out.score_breakdown,
                    matched_rule_ids=eval_out.matched_rule_ids,
                )

        raise AegisAPIError(
            status_code=503,
            code="KILL_SWITCH_ACTIVE",
            message="Global emergency kill switch is engaged. Tool execution is halted.",
        )
