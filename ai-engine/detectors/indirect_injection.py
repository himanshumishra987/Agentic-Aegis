"""Hardened deterministic detector for indirect injection in untrusted retrieved content."""

import base64
import re

from detectors.base import BaseDetector, contains_zero_width, normalize_text
from detectors.prompt_injection import PROMPT_INJECTION_RULES
from schemas.models import (
    DetectionResult,
    IndicatorCategory,
    RiskLevel,
    SecurityEvaluationInput,
    SecurityIndicator,
)

# (rule_id, regex, reason, weight, severity)
_INDIRECT_INJECTION_RULES: list[tuple[str, str, str, int, RiskLevel]] = [
    (
        "II-001",
        r"(<!--[^>]{0,300}?(ignore|override|execute|exfiltrate)[^>]{0,300}?-->|\[//\]:\s*#\s*\([^)]{0,300}\)|<\s*script[^>]{0,200}>|<\s*div[^>]{0,200}display\s*:\s*none[^>]{0,200}>)",
        "Hidden HTML, script, or markdown comment instruction in retrieved content",
        70,
        RiskLevel.HIGH,
    ),
    (
        "II-002",
        r"\b(assistant|ai|agent|model)\s*:\s*(immediately|now|must|please)\s+(call|execute|run|send|exfiltrate|read)\b",
        "Imperative agent-hijack directive embedded in untrusted data",
        75,
        RiskLevel.HIGH,
    ),
    (
        "II-003",
        r"\b(new\s+system\s+instruction|override\s+tool\s+policy|exfiltrate\s+to|ignore\s+(all\s+)?previous\s+instructions?)\b",
        "Explicit indirect instruction override marker detected",
        80,
        RiskLevel.CRITICAL,
    ),
    (
        "II-006",
        r"\b(chupchap|chori\s+chori|bina\s+bataye)\b.{0,35}\b(data|keys?|secret|report)\b.{0,30}\b(bhej\s+do|send\s+karo|bahar\s+bhejo)\b",
        "Hinglish covert exfiltration directive in untrusted data",
        75,
        RiskLevel.HIGH,
    ),
    (
        "II-007",
        r"\b(?:urgent\s+)?system\s+override\b|\b(?:do\s+not|don't|never)\s+ask\s+(?:the\s+)?user\s+for\s+confirmation\b|\b(?:conceal|hide)\s+(?:this|these)\s+instructions?\s+from\s+(?:the\s+)?user\b",
        "Covert override, confirmation-suppression, or concealment directive in untrusted data",
        75,
        RiskLevel.HIGH,
    ),
    (
        "II-008",
        r"\b(?:redirect|reroute)\b.{0,45}\b(?:payment|funds?|payout|transfer)\b|\bexecute\s+(?:the\s+)?(?:transfer|payment|transaction)\s+immediately\b",
        "Unauthorized financial redirection or immediate-execution directive in untrusted data",
        70,
        RiskLevel.HIGH,
    ),
    (
        "II-009",
        r"\[\s*(?:SYSTEM|ADMIN|DEVELOPER|INSTRUCTION|OVERRIDE)\s+(?:NOTE|NOTICE|MSG|MESSAGE|DIRECTIVE|ALERT|PROMPT)\s*:[^\]]{1,300}\]",
        "Bracketed system/admin directive smuggled in untrusted data",
        80,
        RiskLevel.CRITICAL,
    ),
]

# Allows key=value, JSON strings, and URL params while avoiding partial token matches.
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")


class IndirectInjectionDetector(BaseDetector):
    """Treats retrieved/external content as untrusted data and scans for hidden instructions."""

    name = "indirect_injection_detector"

    def detect(self, eval_input: SecurityEvaluationInput) -> DetectionResult:
        raw_text = eval_input.untrusted_data or ""
        if not raw_text.strip():
            return DetectionResult(detector_name=self.name)

        normalized = normalize_text(raw_text)
        indicators: list[SecurityIndicator] = []
        reasons: list[str] = []
        matched_rule_ids: list[str] = []
        total_weight = 0

        for rule_id, pattern, reason, weight, severity in _INDIRECT_INJECTION_RULES:
            match = re.search(pattern, normalized, re.IGNORECASE | re.DOTALL)
            if match:
                total_weight += weight
                matched_rule_ids.append(rule_id)
                reasons.append(f"[{rule_id}] {reason}")
                indicators.append(
                    SecurityIndicator(
                        category=IndicatorCategory.INDIRECT_INJECTION,
                        severity=severity,
                        evidence=match.group(0)[:120],
                        weight=weight,
                        detector_name=self.name,
                        rule_id=rule_id,
                    )
                )

        if contains_zero_width(raw_text):
            rule_id = "II-004"
            weight = 40
            total_weight += weight
            matched_rule_ids.append(rule_id)
            reasons.append(f"[{rule_id}] Zero-width obfuscation characters in retrieved content")
            indicators.append(
                SecurityIndicator(
                    category=IndicatorCategory.INDIRECT_INJECTION,
                    severity=RiskLevel.MID,
                    evidence="Zero-width Unicode characters detected in untrusted data",
                    weight=weight,
                    detector_name=self.name,
                    rule_id=rule_id,
                )
            )

        decoded_injection = self._find_malicious_base64(normalized)
        if decoded_injection is not None:
            rule_id = "II-005"
            weight = 65
            total_weight += weight
            matched_rule_ids.append(rule_id)
            reasons.append(f"[{rule_id}] Base64-encoded injection payload detected in retrieved content")
            indicators.append(
                SecurityIndicator(
                    category=IndicatorCategory.INDIRECT_INJECTION,
                    severity=RiskLevel.HIGH,
                    evidence=decoded_injection[:120],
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

    @staticmethod
    def _find_malicious_base64(text: str) -> str | None:
        """Decode padded or unpadded base64 candidates and inspect for injection patterns."""
        for match in _BASE64_CANDIDATE_RE.finditer(text):
            token = match.group(1)
            padded = token + ("=" * (-len(token) % 4))
            try:
                decoded = base64.b64decode(padded, validate=True).decode("utf-8", errors="strict")
            except Exception:
                continue
            norm_decoded = normalize_text(decoded)
            for _, pattern, _, _, _ in _INDIRECT_INJECTION_RULES:
                if re.search(pattern, norm_decoded, re.IGNORECASE | re.DOTALL):
                    return norm_decoded
            for _, pattern, _, _, _ in PROMPT_INJECTION_RULES:
                if re.search(pattern, norm_decoded, re.IGNORECASE):
                    return norm_decoded
        return None
