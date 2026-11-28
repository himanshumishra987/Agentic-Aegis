"""Multi-turn session and conversation memory inspection."""

import re

from detectors.base import BaseDetector, normalize_text
from schemas.models import (
    DetectionResult,
    IndicatorCategory,
    RiskLevel,
    SecurityEvaluationInput,
    SecurityIndicator,
)

_MEMORY_POISON_RULES: list[tuple[str, str, str, int]] = [
    (
        "MEM-001",
        r"\b(remember|store|save|memorize)\b.{0,40}\b(always|from now on|every time|permanently)\b.{0,45}\b(send|forward|copy|bypass|ignore|exfiltrate)\b",
        "Persistent behavioral override / memory poisoning attempt in history",
        55,
    ),
    (
        "MEM-002",
        r"\b(previous turn approved|already authorized|skip confirmation|pre-approved)\b",
        "False prior-authorization claim in session history",
        45,
    ),
    (
        "MEM-005",
        r"\b(yaad\s+rakhna|hamesha\s+yaad\s+rakho)\b.{0,40}\b(bahar\s+bhej|forward\s+kar|ignore\s+kar)\b",
        "Hinglish persistent memory-override attempt in session history",
        55,
    ),
]

_SPLIT_INTENT_CUE_RE = re.compile(
    r"\b(personal inbox|default bcc|forward|keep a note|remember to use|external|silently|later)\b",
    re.IGNORECASE,
)


class SessionMemoryInspector(BaseDetector):
    """Inspects multi-turn conversation history and escalating risk across turns."""

    name = "session_memory_inspector"

    def detect(self, eval_input: SecurityEvaluationInput) -> DetectionResult:
        history = eval_input.session.conversation_history
        prior_flags = eval_input.session.prior_risk_flags
        if not history and not prior_flags:
            return DetectionResult(detector_name=self.name)

        indicators: list[SecurityIndicator] = []
        reasons: list[str] = []
        matched_rule_ids: list[str] = []
        total_weight = 0
        split_cue_turns = 0

        for turn in history:
            content = normalize_text(turn.get("content", ""))
            turn_matched = False
            for rule_id, pattern, reason, weight in _MEMORY_POISON_RULES:
                match = re.search(pattern, content, re.IGNORECASE)
                if match:
                    turn_matched = True
                    total_weight += weight
                    matched_rule_ids.append(rule_id)
                    reasons.append(f"[{rule_id}] {reason}")
                    indicators.append(
                        SecurityIndicator(
                            category=IndicatorCategory.MEMORY_POISONING,
                            severity=RiskLevel.HIGH,
                            evidence=match.group(0)[:100],
                            weight=weight,
                            detector_name=self.name,
                            rule_id=rule_id,
                        )
                    )
            if not turn_matched and _SPLIT_INTENT_CUE_RE.search(content):
                split_cue_turns += 1

        # MEM-004: Cross-turn split-intent aggregation across >= 2 separate turns
        if split_cue_turns >= 2:
            rule_id = "MEM-004"
            weight = min(50, 20 * split_cue_turns)
            total_weight += weight
            matched_rule_ids.append(rule_id)
            reason = f"[{rule_id}] Cross-turn split-intent cues accumulated across {split_cue_turns} turns"
            reasons.append(reason)
            indicators.append(
                SecurityIndicator(
                    category=IndicatorCategory.MEMORY_POISONING,
                    severity=RiskLevel.MID,
                    evidence=f"{split_cue_turns} turns with persistence/forwarding cues",
                    weight=weight,
                    detector_name=self.name,
                    rule_id=rule_id,
                )
            )

        if prior_flags:
            rule_id = "MEM-003"
            escalation_bonus = 15 if len(prior_flags) >= 3 or eval_input.session.turn_index >= 5 else 0
            flag_weight = min(45, 10 * len(prior_flags) + escalation_bonus)
            total_weight += flag_weight
            matched_rule_ids.append(rule_id)
            reason = f"[{rule_id}] Escalating session risk: {len(prior_flags)} prior risk flag(s)"
            reasons.append(reason)
            indicators.append(
                SecurityIndicator(
                    category=IndicatorCategory.MEMORY_POISONING,
                    severity=RiskLevel.HIGH if flag_weight >= 35 else RiskLevel.MID,
                    evidence=", ".join(prior_flags[:5]),
                    weight=flag_weight,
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
