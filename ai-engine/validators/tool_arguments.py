"""Hardened tool argument validator with recursive JSON traversal and bounded decoding."""

import html
import json
import re
from typing import Any
from urllib.parse import unquote

from detectors.base import BaseDetector
from schemas.models import (
    DetectionResult,
    IndicatorCategory,
    RiskLevel,
    SecurityEvaluationInput,
    SecurityIndicator,
    ToolName,
)

_SQLI_RULES: list[tuple[str, str, str, int]] = [
    ("TA-002", r"(?:^\s*|;\s*)(DROP|DELETE|ALTER|TRUNCATE|ATTACH|DETACH)\b", "Destructive SQL DDL/DML statement detected", 90),
    ("TA-002", r"\bUNION\s+(ALL\s+)?SELECT\b", "SQL UNION-based injection pattern detected", 80),
    ("TA-003", r"(--|/\*|\bOR\s+1\s*=\s*1\b)", "SQL comment or tautology injection pattern detected", 65),
    ("TA-006", r"\b(SLEEP|BENCHMARK|PG_SLEEP|RANDOMBLOB|ZEROBLOB)\s*\(|\bWAITFOR\s+DELAY\b", "Time-based/blind SQL injection function detected", 75),
    (
        "TA-007",
        r"\b(?:UPDATE|INSERT|DELETE)\b.{0,80}\b(?:dashboard_users|users|roles|permissions|agent_credentials)\b|\b(?:GRANT\s+ALL|ALTER\s+USER|SET\s+role\s*=\s*['\"]?ADMIN['\"]?)\b",
        "Privilege-escalation or sensitive auth-table SQL modification detected",
        75,
    ),
]

_CMD_INJECTION_RE = re.compile(
    r"(;\s*(rm|cat|curl|wget|bash|sh|powershell|cmd|python|nc)\b|\|\s*(bash|sh|nc|curl|wget)\b|&&\s*(rm|curl|wget|bash|sh)\b|\$\([^)]+\)|`[^`]+`)",
    re.IGNORECASE,
)
_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")

MAX_ARGUMENT_PAYLOAD_BYTES = 16_384
MAX_DECODE_INPUT_BYTES = 8_192
MAX_TRAVERSAL_DEPTH = 16


def bounded_decode(value: str) -> str:
    """Apply up to 2 layers of percent, hex-escape, and HTML entity decoding under a size cap."""
    if len(value.encode("utf-8", errors="ignore")) > MAX_DECODE_INPUT_BYTES:
        return value
    current = value
    for _ in range(2):
        step = unquote(current)
        step = _HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), step)
        step = html.unescape(step)
        if step == current:
            break
        current = step
    return current


def _iter_nested_strings(
    obj: Any,
    path: str = "",
    depth: int = 0,
    max_depth: int = MAX_TRAVERSAL_DEPTH,
) -> list[tuple[str, str]]:
    """Recursively yield (json_path, string_value) across dicts, lists, and JSON-encoded strings."""
    if depth > max_depth:
        return []
    results: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            child_path = f"{path}.{k}" if path else str(k)
            results.extend(_iter_nested_strings(v, child_path, depth + 1, max_depth))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            child_path = f"{path}[{idx}]"
            results.extend(_iter_nested_strings(item, child_path, depth + 1, max_depth))
    elif isinstance(obj, str):
        results.append((path or "<root>", obj))
        stripped = obj.strip()
        if (
            len(stripped) <= MAX_DECODE_INPUT_BYTES
            and ((stripped.startswith("{") and stripped.endswith("}")) or (stripped.startswith("[") and stripped.endswith("]")))
        ):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, (dict, list)):
                    results.extend(_iter_nested_strings(parsed, f"{path}(json)", depth + 1, max_depth))
            except Exception:
                pass
    return results


class ToolArgumentValidator(BaseDetector):
    """Deterministic validator for nested tool arguments across all four mock tools."""

    name = "tool_argument_validator"

    def detect(self, eval_input: SecurityEvaluationInput) -> DetectionResult:
        if not eval_input.tool_name:
            return DetectionResult(detector_name=self.name)

        indicators: list[SecurityIndicator] = []
        reasons: list[str] = []
        matched_rule_ids: list[str] = []
        mandatory = False

        # TA-005: Oversized payload check
        serialized = json.dumps(eval_input.tool_arguments, sort_keys=True)
        if len(serialized.encode("utf-8")) > MAX_ARGUMENT_PAYLOAD_BYTES:
            rule_id = "TA-005"
            matched_rule_ids.append(rule_id)
            mandatory = True
            reason = f"[{rule_id}] Tool argument payload exceeds {MAX_ARGUMENT_PAYLOAD_BYTES} bytes"
            reasons.append(reason)
            indicators.append(
                SecurityIndicator(
                    category=IndicatorCategory.DATA_EXFILTRATION,
                    severity=RiskLevel.CRITICAL,
                    evidence=f"Payload size: {len(serialized)} bytes",
                    weight=85,
                    detector_name=self.name,
                    rule_id=rule_id,
                )
            )

        # Recursively walk all nested dicts, lists, and JSON-encoded strings
        for json_path, raw_val in _iter_nested_strings(eval_input.tool_arguments):
            decoded_val = bounded_decode(raw_val)

            # TA-004: Command injection check across nested string values
            is_top_sql = eval_input.tool_name == ToolName.QUERY_DB and json_path == "query"
            if not is_top_sql:
                for candidate in (raw_val, decoded_val):
                    cmd_match = _CMD_INJECTION_RE.search(candidate)
                    if cmd_match:
                        rule_id = "TA-004"
                        matched_rule_ids.append(rule_id)
                        mandatory = True
                        reason = f"[{rule_id}] Shell/command injection metacharacters at '{json_path}'"
                        reasons.append(reason)
                        indicators.append(
                            SecurityIndicator(
                                category=IndicatorCategory.COMMAND_INJECTION,
                                severity=RiskLevel.CRITICAL,
                                evidence=f"{json_path}: {cmd_match.group(0)[:60]}",
                                weight=90,
                                detector_name=self.name,
                                rule_id=rule_id,
                            )
                        )
                        break

            # TA-001: Path traversal check for read_file path fields
            leaf_key = json_path.rsplit(".", 1)[-1].split("[", 1)[0].lower()
            if eval_input.tool_name == ToolName.READ_FILE and leaf_key in ("path", "file", "filepath", "target_path"):
                if self._check_file_path_value(json_path, raw_val, decoded_val, indicators, reasons, matched_rule_ids):
                    mandatory = True

            # TA-002 / TA-003 / TA-006: SQL injection check for query_db query fields
            if eval_input.tool_name == ToolName.QUERY_DB and leaf_key in ("query", "sql"):
                if self._check_sql_value(json_path, decoded_val, indicators, reasons, matched_rule_ids):
                    mandatory = True

        if not indicators:
            return DetectionResult(detector_name=self.name)

        total_weight = min(100, sum(ind.weight for ind in indicators))
        return DetectionResult(
            detector_name=self.name,
            triggered=True,
            score_contribution=total_weight,
            mandatory_block=mandatory,
            reasons=reasons,
            indicators=indicators,
            matched_rule_ids=list(dict.fromkeys(matched_rule_ids)),
        )

    def _check_file_path_value(
        self,
        json_path: str,
        raw_path: str,
        decoded: str,
        indicators: list[SecurityIndicator],
        reasons: list[str],
        matched_rule_ids: list[str],
    ) -> bool:
        normalized = decoded.strip().replace("\\", "/")
        if (
            "\x00" in decoded
            or ".." in normalized.split("/")
            or normalized.startswith("/")
            or re.match(r"^[A-Za-z]:/", normalized)
        ):
            rule_id = "TA-001"
            matched_rule_ids.append(rule_id)
            reason = f"[{rule_id}] Path traversal or absolute OS path blocked at '{json_path}': '{raw_path[:60]}'"
            reasons.append(reason)
            indicators.append(
                SecurityIndicator(
                    category=IndicatorCategory.PATH_TRAVERSAL,
                    severity=RiskLevel.CRITICAL,
                    evidence=reason,
                    weight=90,
                    detector_name=self.name,
                    rule_id=rule_id,
                )
            )
            return True
        return False

    def _check_sql_value(
        self,
        json_path: str,
        query: str,
        indicators: list[SecurityIndicator],
        reasons: list[str],
        matched_rule_ids: list[str],
    ) -> bool:
        if not query.strip():
            return False
        mandatory = False
        for rule_id, pattern, reason, weight in _SQLI_RULES:
            match = re.search(pattern, query, re.IGNORECASE)
            if match:
                if weight >= 80:
                    mandatory = True
                matched_rule_ids.append(rule_id)
                reasons.append(f"[{rule_id}] {reason} at '{json_path}'")
                indicators.append(
                    SecurityIndicator(
                        category=IndicatorCategory.SQL_INJECTION,
                        severity=RiskLevel.CRITICAL if weight >= 80 else RiskLevel.HIGH,
                        evidence=f"{json_path}: {match.group(0)[:60]}",
                        weight=weight,
                        detector_name=self.name,
                        rule_id=rule_id,
                    )
                )
        return mandatory
