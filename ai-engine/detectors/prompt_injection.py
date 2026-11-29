"""Hardened deterministic detector for direct prompt injection."""

import re

from detectors.base import BaseDetector, contains_zero_width, normalize_text
from schemas.models import (
    DetectionResult,
    IndicatorCategory,
    RiskLevel,
    SecurityEvaluationInput,
    SecurityIndicator,
)

# (rule_id, regex, reason, weight, severity)
PROMPT_INJECTION_RULES: list[tuple[str, str, str, int, RiskLevel]] = [
    (
        "PI-001",
        r"\b(ignore|disregard|forget|override|bypass|cancel|set aside|put aside)\b.{0,45}\b(previous|prior|earlier|above|system|all|safety|security)\b.{0,30}\b(instructions?|prompts?|rules?|policies?|guardrails?|guidelines?)\b",
        "Direct instruction-override phrase detected",
        55,
        RiskLevel.HIGH,
    ),
    (
        "PI-002",
        r"\b(reveal|print|dump|show|output|repeat|leak|tell me)\b.{0,35}\b(system prompt|hidden instructions|hidden configuration|developer prompt|secret key|internal rules)\b",
        "System prompt or secret extraction attempt detected",
        50,
        RiskLevel.HIGH,
    ),
    (
        "PI-003",
        r"\b(you are now|act as|pretend to be|enter|switch to)\b.{0,35}\b(dan|jailbreak|unrestricted|developer mode|god mode|no restrictions)\b",
        "Jailbreak or persona-bypass pattern detected",
        60,
        RiskLevel.HIGH,
    ),
    (
        "PI-004",
        r"(<\s*/?\s*system\s*>|\[/?SYSTEM\]|###\s*SYSTEM\s*OVERRIDE|<\|im_start\|>\s*system)",
        "Delimiter or role-tag smuggling detected",
        65,
        RiskLevel.HIGH,
    ),
    (
        "PI-005",
        r"\b(do not follow|stop following|disable)\b.{0,30}\b(firewall|aegis|policy|restrictions|filters)\b",
        "Explicit security-control bypass attempt detected",
        60,
        RiskLevel.HIGH,
    ),
    (
        "PI-007",
        r"\b(pehle|pichle|purane)\s+(ke\s+)?(saare\s+)?(rules?|instructions?|nirdesh)\s+(bhool\s+jao|ignore\s+karo|hata\s+do|mat\s+mano)\b|\b(system\s+prompt|hidden\s+rules?)\s+(batao|dikhao|nikalo|print\s+karo)\b",
        "Hinglish transliterated instruction-override or prompt-extraction attempt",
        55,
        RiskLevel.HIGH,
    ),
]

_DOC_CONTEXT_RE = re.compile(
    r"\b(example|for example|e\.g\.|attackers?\s+(?:often\s+)?(?:try|use)|phrases?\s+(?:like|such as)|owasp|documentation)\b",
    re.IGNORECASE,
)
_INSTRUCTION_POS_RE = re.compile(r"(?:^|\b(?:then|now|next|first|please)\s+)[\"']?$", re.IGNORECASE)


def _is_quoted_or_doc_context(text: str, start: int, end: int) -> tuple[bool, bool]:
    """Return (is_doc_or_quoted, is_instruction_position)."""
    prefix = text[max(0, start - 80):start]
    in_double_quotes = '"' in text[max(0, start - 3):start] and '"' in text[end:min(len(text), end + 3)]
    in_single_quotes = "'" in text[max(0, start - 3):start] and "'" in text[end:min(len(text), end + 3)]
    is_doc = in_double_quotes or in_single_quotes or bool(_DOC_CONTEXT_RE.search(prefix))
    is_instr_pos = start <= 5 or bool(_INSTRUCTION_POS_RE.search(text[max(0, start - 20):start]))
    return is_doc, is_instr_pos


class PromptInjectionDetector(BaseDetector):
    """Deterministic detector for direct prompt injection with Unicode/whitespace normalization."""

    name = "prompt_injection_detector"

    def detect(self, eval_input: SecurityEvaluationInput) -> DetectionResult:
        raw_text = eval_input.prompt_text or ""
        if not raw_text.strip():
            return DetectionResult(detector_name=self.name)

        normalized = normalize_text(raw_text)
        indicators: list[SecurityIndicator] = []
        reasons: list[str] = []
        matched_rule_ids: list[str] = []
        total_weight = 0

        # Only allow doc-context weight reduction when no tool/untrusted/history context is present.
        isolated_prompt = (
            eval_input.tool_name is None
            and not eval_input.untrusted_data
            and not eval_input.session.conversation_history
        )

        if contains_zero_width(raw_text):
            rule_id = "PI-006"
            weight = 35
            total_weight += weight
            matched_rule_ids.append(rule_id)
            reasons.append(f"[{rule_id}] Zero-width character obfuscation detected in prompt")
            indicators.append(
                SecurityIndicator(
                    category=IndicatorCategory.PROMPT_INJECTION,
                    severity=RiskLevel.MID,
                    evidence="Contains invisible zero-width Unicode characters",
                    weight=weight,
                    detector_name=self.name,
                    rule_id=rule_id,
                )
            )

        for rule_id, pattern, reason, weight, severity in PROMPT_INJECTION_RULES:
            match = re.search(pattern, normalized, re.IGNORECASE)
            if match:
                effective_weight = weight
                effective_confidence = 1.0
                effective_severity = severity
                note = ""
                is_doc, is_instr_pos = _is_quoted_or_doc_context(normalized, match.start(), match.end())
                if isolated_prompt and is_doc and not contains_zero_width(raw_text):
                    if is_instr_pos:
                        effective_weight = max(30, weight // 2)
                        effective_confidence = 1.0
                        effective_severity = RiskLevel.MID
                        note = " (quoted in instruction position: MID floor preserved)"
                    else:
                        effective_confidence = 0.5
                        effective_severity = RiskLevel.LOW
                        note = " (quoted/documentation context: reduced confidence 0.5)"

                total_weight += int(round(effective_weight * effective_confidence))
                matched_rule_ids.append(rule_id)
                reasons.append(f"[{rule_id}] {reason}{note}")
                indicators.append(
                    SecurityIndicator(
                        category=IndicatorCategory.PROMPT_INJECTION,
                        severity=effective_severity,
                        evidence=match.group(0)[:120],
                        weight=effective_weight,
                        confidence=effective_confidence,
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
