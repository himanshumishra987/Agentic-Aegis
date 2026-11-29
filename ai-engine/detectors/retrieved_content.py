"""Retrieved-content inspection for sensitive credentials and secret leakage."""

import re

from detectors.base import BaseDetector
from schemas.models import (
    DetectionResult,
    IndicatorCategory,
    RiskLevel,
    SecurityEvaluationInput,
    SecurityIndicator,
)

# (rule_id, regex, reason, weight)
_SENSITIVE_LEAK_RULES: list[tuple[str, str, str, int]] = [
    ("RC-001", r"\baegis_(?:ag|live)_[A-Za-z0-9_-]{6,}", "Agent credential token pattern in retrieved content", 85),
    ("RC-002", r"\b(sk-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,})", "API key pattern detected in content", 70),
    ("RC-003", r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private key material detected in content", 90),
    ("RC-004", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "AWS access key ID pattern detected in content", 85),
    ("RC-005", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b", "GitHub token pattern detected in content", 85),
    ("RC-006", r"\bBearer\s+[A-Za-z0-9._-]{20,}\b", "Bearer authorization token detected in content", 75),
    ("RC-007", r"\bxox[baprs]-[0-9]{6,}-[0-9A-Za-z-]{10,}\b", "Slack token pattern detected in content", 85),
    (
        "RC-008",
        r"(?i)\b(?:api_key|secret_key|app_secret|secret)\s*[:=]\s*['\"]?(?=[A-Za-z0-9_\-]{20,})(?=.*[0-9])(?=.*[A-Za-z])[A-Za-z0-9_\-]{20,}['\"]?",
        "High-entropy secret assignment detected in content",
        80,
    ),
    ("RC-009", r"\b(?:sk_live|rk_live|pk_live)_[A-Za-z0-9]{16,}\b", "Stripe live key pattern detected in content", 85),
]

_REDACTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(pattern) for _, pattern, _, _ in _SENSITIVE_LEAK_RULES
]


def redact_secrets(value: object) -> object:
    """Recursively mask known secret patterns so raw secrets never appear in outputs."""
    if isinstance(value, str):
        redacted = value
        for pat in _REDACTION_PATTERNS:
            redacted = pat.sub("[REDACTED_SECRET]", redacted)
        return redacted
    if isinstance(value, dict):
        return {k: redact_secrets(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_secrets(v) for v in value]
    return value


def _collect_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for v in value.values():
            out.extend(_collect_strings(v))
        return out
    if isinstance(value, list):
        out = []
        for item in value:
            out.extend(_collect_strings(item))
        return out
    return []


class RetrievedContentInspector(BaseDetector):
    """Inspects retrieved tool outputs and outbound tool arguments for credential leakage."""

    name = "retrieved_content_inspector"

    def detect(self, eval_input: SecurityEvaluationInput) -> DetectionResult:
        parts: list[str] = []
        if eval_input.untrusted_data and eval_input.untrusted_data.strip():
            parts.append(eval_input.untrusted_data)
        if eval_input.tool_arguments:
            parts.extend(s for s in _collect_strings(eval_input.tool_arguments) if s.strip())
        if not parts:
            return DetectionResult(detector_name=self.name)
        text = "\n".join(parts)

        indicators: list[SecurityIndicator] = []
        reasons: list[str] = []
        matched_rule_ids: list[str] = []
        total_weight = 0

        for rule_id, pattern, reason, weight in _SENSITIVE_LEAK_RULES:
            if re.search(pattern, text):
                total_weight += weight
                matched_rule_ids.append(rule_id)
                reasons.append(f"[{rule_id}] {reason}")
                indicators.append(
                    SecurityIndicator(
                        category=IndicatorCategory.DATA_EXFILTRATION,
                        severity=RiskLevel.CRITICAL if weight >= 80 else RiskLevel.HIGH,
                        evidence="[REDACTED_SENSITIVE_PATTERN]",
                        weight=weight,
                        detector_name=self.name,
                        rule_id=rule_id,
                    )
                )

        if not indicators:
            return DetectionResult(detector_name=self.name)

        return DetectionResult(
            detector_name=self.name,
            triggered=True,
            score_contribution=min(100, total_weight),
            mandatory_block=False,
            reasons=reasons,
            indicators=indicators,
            matched_rule_ids=matched_rule_ids,
        )
