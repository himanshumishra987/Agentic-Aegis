"""Deterministic policy rule evaluator, safe regex validation, and rule loader."""

import json
import re

from schemas.models import (
    IndicatorCategory,
    PolicyConfig,
    PolicyEvaluationResult,
    SecurityEvaluationInput,
    SecurityIndicator,
    SecurityRule,
)

# Heuristic check for nested quantifiers / catastrophic backtracking patterns
_REDOS_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\([^)]*[+*][^)]*\)[+*]"),
    re.compile(r"\(\.\*\)\s*[+*]"),
    re.compile(r"\(\.\+\)\s*[+*]"),
]
MAX_RULE_PATTERN_LENGTH = 500


class InvalidRulePatternError(ValueError):
    """Raised when a security rule pattern is invalid or unsafe."""


class PolicyEvaluator:
    """Evaluates declarative SecurityRule definitions deterministically."""

    def evaluate(self, eval_input: SecurityEvaluationInput) -> PolicyEvaluationResult:
        rules = eval_input.policy_config.rules
        if not rules:
            return PolicyEvaluationResult()

        searchable_parts: list[str] = []
        if eval_input.prompt_text:
            searchable_parts.append(eval_input.prompt_text)
        if eval_input.untrusted_data:
            searchable_parts.append(eval_input.untrusted_data)
        if eval_input.tool_arguments:
            searchable_parts.append(json.dumps(eval_input.tool_arguments, sort_keys=True))
        corpus = "\n".join(searchable_parts)

        mandatory_violation = False
        matched_rule_ids: list[str] = []
        score_contribution = 0
        reasons: list[str] = []
        indicators: list[SecurityIndicator] = []

        for rule in rules:
            if not rule.enabled:
                continue
            if rule.boundary is not None and rule.boundary != eval_input.boundary:
                continue
            if rule.target_tool is not None and rule.target_tool != eval_input.tool_name:
                continue

            if self._matches_rule(rule, corpus):
                matched_rule_ids.append(rule.rule_id)
                score_contribution += rule.score_weight
                if rule.mandatory_block:
                    mandatory_violation = True
                reasons.append(f"Policy rule matched [{rule.rule_code}]: {rule.name}")
                indicators.append(
                    SecurityIndicator(
                        category=IndicatorCategory.POLICY_VIOLATION,
                        severity=rule.severity,
                        evidence=f"Rule {rule.rule_code} ({rule.name}) matched",
                        weight=rule.score_weight,
                        detector_name="policy_evaluator",
                        rule_id=rule.rule_id,
                    )
                )

        return PolicyEvaluationResult(
            mandatory_violation=mandatory_violation,
            matched_rule_ids=matched_rule_ids,
            score_contribution=min(100, score_contribution),
            reasons=reasons,
            indicators=indicators,
        )

    @staticmethod
    def _matches_rule(rule: SecurityRule, corpus: str) -> bool:
        if not corpus:
            return False
        if not PolicyEvaluator.validate_rule_pattern(rule.pattern):
            return False
        return re.search(rule.pattern, corpus, re.IGNORECASE) is not None

    @staticmethod
    def validate_rule_pattern(pattern: str) -> bool:
        """Validate regex syntax and reject basic catastrophic-backtracking risks."""
        if not pattern or len(pattern) > MAX_RULE_PATTERN_LENGTH:
            return False
        for redos_re in _REDOS_PATTERNS:
            if redos_re.search(pattern):
                return False
        try:
            re.compile(pattern)
            return True
        except re.error:
            return False

    @classmethod
    def load_rules(
        cls,
        rules: list[SecurityRule],
        policy_version: int,
        base_config: PolicyConfig | None = None,
    ) -> PolicyConfig:
        """Validate and load a versioned rule set into a PolicyConfig."""
        for rule in rules:
            if not cls.validate_rule_pattern(rule.pattern):
                raise InvalidRulePatternError(
                    f"Rule '{rule.rule_id}' ({rule.rule_code}) has invalid or unsafe regex pattern"
                )
        cfg = base_config.model_copy(deep=True) if base_config else PolicyConfig()
        cfg.policy_version = policy_version
        cfg.rules = list(rules)
        return cfg
