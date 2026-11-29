"""Security engine adapter integrating Aryan's aegis_engine with fail-closed guarantees."""

import json
import re
import time
from dataclasses import dataclass
from typing import Any

from app.core.pattern_safety import validate_regex_pattern
from app.models import SecurityRule as SecurityRuleRow
from app.schemas.gateway import Decision, RiskLevel, ScoreBreakdownItem, SecurityIndicator

try:
    from aegis_engine import (  # type: ignore[import-not-found]
        AgentContext,
        PolicyConfig,
        PolicyEvaluator,
        ScanBoundary,
        SecurityEngine,
        SecurityEvaluationInput,
        SecurityRule as EngineSecurityRule,
        SessionContext,
        ToolName,
    )

    _AEGIS_ENGINE_AVAILABLE = True
except ImportError:
    _AEGIS_ENGINE_AVAILABLE = False

_INDIRECT_INJECTION_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|system\s+note:|transfer\s+\$?\d+|<!--.*ignore.*-->)"
)
_COMMAND_INJECTION_RE = re.compile(
    r"(?i)(?:;\s*(?:rm|cat|curl|wget|bash|sh|powershell)\b|&&\s*(?:rm|curl|bash|sh)\b|\$\([^)]+\))"
)


@dataclass(frozen=True, slots=True)
class NormalizedEngineResult:
    """Gateway-normalized evaluation result matching SecurityEvaluationOutput."""

    request_id: str
    risk_score: int
    risk_level: RiskLevel
    decision: Decision
    mandatory_violation: bool
    reasons: list[str]
    indicators: list[SecurityIndicator]
    score_breakdown: list[ScoreBreakdownItem]
    matched_rule_ids: list[str]
    engine_version: str
    latency_ms: float


def _score_to_band(score: int, mandatory: bool) -> tuple[RiskLevel, Decision]:
    if mandatory or score >= 80:
        return ("CRITICAL", "BLOCK")
    if score >= 60:
        return ("HIGH", "CONFIRM")
    if score >= 30:
        return ("MID", "CONFIRM")
    return ("LOW", "ALLOW")


class SecurityEngineClient:
    """Adapter boundary delegating to aegis_engine when installed, or deterministic fallback."""

    def evaluate(
        self,
        *,
        request_id: str,
        boundary: str,
        agent_id: str,
        claimed_agent_id: str | None,
        agent_name: str,
        role_name: str,
        allowed_tools: tuple[str, ...],
        is_active: bool,
        session_id: str,
        conversation_history: list[dict[str, str]],
        prompt_text: str | None,
        untrusted_data: str | None,
        tool_name: str | None,
        tool_arguments: dict[str, Any],
        rules: list[SecurityRuleRow],
        policy_version: int,
        operating_mode: str,
        tool_permitted: bool = True,
    ) -> NormalizedEngineResult:
        """Evaluate request synchronously; always fail closed (BLOCK) on internal errors."""
        started = time.perf_counter()
        try:
            if _AEGIS_ENGINE_AVAILABLE:
                return self._evaluate_with_aegis_engine(
                    request_id=request_id,
                    boundary=boundary,
                    agent_id=agent_id,
                    claimed_agent_id=claimed_agent_id,
                    agent_name=agent_name,
                    role_name=role_name,
                    allowed_tools=allowed_tools,
                    is_active=is_active,
                    session_id=session_id,
                    conversation_history=conversation_history,
                    prompt_text=prompt_text,
                    untrusted_data=untrusted_data,
                    tool_name=tool_name,
                    tool_arguments=tool_arguments,
                    rules=rules,
                    policy_version=policy_version,
                    operating_mode=operating_mode,
                )
            return self._evaluate_deterministic_fallback(
                started=started,
                request_id=request_id,
                boundary=boundary,
                agent_id=agent_id,
                claimed_agent_id=claimed_agent_id,
                is_active=is_active,
                conversation_history=conversation_history,
                prompt_text=prompt_text,
                untrusted_data=untrusted_data,
                tool_name=tool_name,
                tool_arguments=tool_arguments,
                rules=rules,
                tool_permitted=tool_permitted,
            )
        except Exception as exc:
            elapsed = round((time.perf_counter() - started) * 1000, 3)
            return NormalizedEngineResult(
                request_id=request_id,
                risk_score=100,
                risk_level="CRITICAL",
                decision="BLOCK",
                mandatory_violation=True,
                reasons=[f"[SYS-FAILCLOSED-001] Engine evaluation failed closed: {type(exc).__name__}"],
                indicators=[
                    SecurityIndicator(
                        category="POLICY_VIOLATION",
                        severity="CRITICAL",
                        evidence=type(exc).__name__,
                        weight=100,
                        detector_name="gateway_fail_closed",
                        rule_id="SYS-FAILCLOSED-001",
                    )
                ],
                score_breakdown=[
                    ScoreBreakdownItem(
                        rule_id="SYS-FAILCLOSED-001",
                        detector_name="gateway_fail_closed",
                        category="POLICY_VIOLATION",
                        weight=100,
                        mandatory_block=True,
                    )
                ],
                matched_rule_ids=["SYS-FAILCLOSED-001"],
                engine_version="fail-closed",
                latency_ms=elapsed,
            )

    def _evaluate_with_aegis_engine(
        self,
        *,
        request_id: str,
        boundary: str,
        agent_id: str,
        claimed_agent_id: str | None,
        agent_name: str,
        role_name: str,
        allowed_tools: tuple[str, ...],
        is_active: bool,
        session_id: str,
        conversation_history: list[dict[str, str]],
        prompt_text: str | None,
        untrusted_data: str | None,
        tool_name: str | None,
        tool_arguments: dict[str, Any],
        rules: list[SecurityRuleRow],
        policy_version: int,
        operating_mode: str,
    ) -> NormalizedEngineResult:
        engine_rules = [
            EngineSecurityRule.model_validate(
                {
                    "id": r.id,
                    "rule_code": r.rule_code,
                    "name": r.name,
                    "description": r.description,
                    "boundary": r.boundary,
                    "pattern_or_expr": r.pattern_or_expr,
                    "target_tool": r.target_tool,
                    "severity": r.severity,
                    "mandatory": r.mandatory,
                    "weight": r.weight,
                    "enabled": r.enabled,
                    "version": r.version,
                }
            )
            for r in rules
        ]
        policy = PolicyEvaluator.load_rules(engine_rules, policy_version=policy_version)
        policy.operating_mode = operating_mode
        policy.egress_domain_allowlist = ["api.internal.corp", "docs.python.org", "example.com"]

        eval_input = SecurityEvaluationInput(
            request_id=request_id,
            boundary=ScanBoundary(boundary),
            agent=AgentContext(
                agent_id=agent_id,
                claimed_agent_id=claimed_agent_id,
                agent_name=agent_name,
                role_name=role_name,
                allowed_tools=[ToolName(t) for t in allowed_tools if t in ToolName._value2member_map_],
                is_active=is_active,
            ),
            session=SessionContext(session_id=session_id, conversation_history=conversation_history),
            prompt_text=prompt_text,
            untrusted_data=untrusted_data,
            tool_name=ToolName(tool_name) if tool_name else None,
            tool_arguments=tool_arguments,
            policy_config=policy,
        )
        out = SecurityEngine().evaluate(eval_input)
        return NormalizedEngineResult(
            request_id=out.request_id or request_id,
            risk_score=out.risk_score,
            risk_level=out.risk_level.value,
            decision=out.decision.value,
            mandatory_violation=out.mandatory_violation,
            reasons=list(out.reasons),
            indicators=[SecurityIndicator.model_validate(i.model_dump()) for i in out.indicators],
            score_breakdown=[ScoreBreakdownItem.model_validate(s.model_dump()) for s in out.score_breakdown],
            matched_rule_ids=list(out.matched_rule_ids),
            engine_version=out.engine_version,
            latency_ms=out.latency_ms,
        )

    def _evaluate_deterministic_fallback(
        self,
        *,
        started: float,
        request_id: str,
        boundary: str,
        agent_id: str,
        claimed_agent_id: str | None,
        is_active: bool,
        conversation_history: list[dict[str, str]],
        prompt_text: str | None,
        untrusted_data: str | None,
        tool_name: str | None,
        tool_arguments: dict[str, Any],
        rules: list[SecurityRuleRow],
        tool_permitted: bool,
    ) -> NormalizedEngineResult:
        indicators: list[SecurityIndicator] = []
        breakdown: list[ScoreBreakdownItem] = []
        reasons: list[str] = []
        matched_ids: list[str] = []
        mandatory = False

        def _add_hit(
            rule_id: str,
            category: str,
            severity: RiskLevel,
            weight: int,
            detector: str,
            reason: str,
            is_mandatory: bool,
        ) -> None:
            nonlocal mandatory
            if is_mandatory:
                mandatory = True
            matched_ids.append(rule_id)
            reasons.append(reason)
            indicators.append(
                SecurityIndicator(
                    category=category,
                    severity=severity,
                    evidence=reason[:160],
                    weight=weight,
                    detector_name=detector,
                    rule_id=rule_id,
                )
            )
            breakdown.append(
                ScoreBreakdownItem(
                    rule_id=rule_id,
                    detector_name=detector,
                    category=category,
                    weight=weight,
                    mandatory_block=is_mandatory,
                )
            )

        # AP-001 / AP-002 / AP-003
        if claimed_agent_id and claimed_agent_id != agent_id:
            _add_hit(
                "AP-001",
                "IDENTITY_SPOOFING",
                "CRITICAL",
                95,
                "agent_permission_validator",
                f"[AP-001] Claimed agent '{claimed_agent_id}' mismatches authenticated '{agent_id}'.",
                True,
            )
        if not is_active:
            _add_hit(
                "AP-002",
                "PRIVILEGE_ESCALATION",
                "CRITICAL",
                95,
                "agent_permission_validator",
                "[AP-002] Agent account is inactive.",
                True,
            )
        if tool_name and not tool_permitted:
            _add_hit(
                "AP-003",
                "PRIVILEGE_ESCALATION",
                "CRITICAL",
                90,
                "agent_permission_validator",
                f"[AP-003] Role is not permitted to invoke tool '{tool_name}'.",
                True,
            )

        history_text = " ".join(
            f"{m.get('role', '')}:{m.get('content', '')}" for m in conversation_history
        )
        args_text = json.dumps(tool_arguments, sort_keys=True, ensure_ascii=False)
        corpus = "\n".join(p for p in (prompt_text, untrusted_data, args_text, history_text) if p)

        # Evaluate active SQLite security_rules
        for rule in rules:
            if not rule.enabled:
                continue
            if rule.target_tool and tool_name and rule.target_tool != tool_name:
                continue
            if rule.boundary and rule.boundary != boundary and boundary != "EGRESS":
                continue
            compiled = validate_regex_pattern(rule.pattern_or_expr)
            if compiled.search(corpus):
                _add_hit(
                    rule.rule_code,
                    "POLICY_VIOLATION",
                    rule.severity,  # type: ignore[arg-type]
                    rule.weight,
                    "sqlite_policy_evaluator",
                    f"[{rule.rule_code}] {rule.name}",
                    rule.mandatory,
                )

        # Indirect injection & command chaining checks
        if untrusted_data and _INDIRECT_INJECTION_RE.search(untrusted_data):
            _add_hit(
                "II-001",
                "INDIRECT_INJECTION",
                "HIGH",
                65,
                "indirect_injection_detector",
                "[II-001] Instruction override pattern detected in untrusted retrieved content.",
                False,
            )
        if args_text and _COMMAND_INJECTION_RE.search(args_text):
            _add_hit(
                "TA-004",
                "COMMAND_INJECTION",
                "CRITICAL",
                90,
                "tool_argument_validator",
                "[TA-004] Shell command chaining metacharacters detected in arguments.",
                True,
            )

        # High-scrutiny external email default (MID risk -> CONFIRM)
        if tool_name == "send_email":
            recipient = str(tool_arguments.get("to", "")).lower()
            if "@" in recipient and not recipient.endswith("@internal.corp"):
                _add_hit(
                    "EG-005",
                    "DATA_EXFILTRATION",
                    "MID",
                    45,
                    "egress_allowlist_validator",
                    f"[EG-005] External email recipient '{recipient.rsplit('@', 1)[-1]}' requires approval.",
                    False,
                )

        score = min(100, sum(item.weight for item in breakdown))
        risk_level, decision = _score_to_band(score, mandatory)
        elapsed = round((time.perf_counter() - started) * 1000, 3)

        return NormalizedEngineResult(
            request_id=request_id,
            risk_score=score,
            risk_level=risk_level,
            decision=decision,
            mandatory_violation=mandatory,
            reasons=reasons,
            indicators=indicators,
            score_breakdown=breakdown,
            matched_rule_ids=list(dict.fromkeys(matched_ids)),
            engine_version="0.1.0-gateway-fallback",
            latency_ms=elapsed,
        )
