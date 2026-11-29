"""Regex pattern validation to reject malformed or ReDoS-prone security rules.

Note: Heuristic static checks reduce ReDoS risk for common patterns, but cannot
mathematically guarantee immunity against every possible backtracking regex.
"""

import re

from app.core.errors import AegisAPIError

MAX_PATTERN_LENGTH = 512
MAX_QUANTIFIER_BOUND = 100
MAX_GROUPS = 24
MAX_QUANTIFIERS = 32
MAX_LOOKAROUNDS = 6

# Heuristic detectors for catastrophic backtracking / nested quantifiers and backreferences
_REDOS_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d+(?:,\d*)?\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+(?:,\d*)?\})"
        ),
        "Nested quantifiers inside repeating group are disallowed (ReDoS risk).",
    ),
    (
        re.compile(r"(?:\.\*|\.\+)\s*[+*?]"),
        "Repeated wildcard quantifier is disallowed (ReDoS risk).",
    ),
    (
        re.compile(r"\([^)]*\|[^)]*\)\s*(?:[+*]|\{\d+(?:,\d*)?\})"),
        "Repeating alternation group is disallowed unless bounded.",
    ),
    (
        re.compile(r"\\[1-9]\d*\s*(?:[+*]|\{\d+(?:,\d*)?\})"),
        "Quantified backreferences are disallowed.",
    ),
)

_QUANTIFIER_RANGE_RE = re.compile(r"(?<!\\)\{(\d+)(?:,(\d*))?\}")
_GROUP_OPEN_RE = re.compile(r"(?<!\\)\(")
_LOOKAROUND_RE = re.compile(r"(?<!\\)\(\?(?:[=!<])")
_QUANTIFIER_TOKEN_RE = re.compile(r"(?<!\\)(?:[+*?]|\{\d+(?:,\d*)?\})")


def validate_regex_pattern(
    pattern: str,
    *,
    max_length: int = MAX_PATTERN_LENGTH,
) -> re.Pattern[str]:
    """Validate and compile a regex pattern safely, rejecting ReDoS-prone expressions."""
    if not isinstance(pattern, str) or not pattern.strip():
        raise AegisAPIError(
            status_code=422,
            code="INVALID_PATTERN",
            message="Pattern must be a non-empty string.",
        )
    if "\x00" in pattern:
        raise AegisAPIError(
            status_code=422,
            code="INVALID_PATTERN",
            message="Pattern must not contain null bytes.",
        )
    if len(pattern) > max_length:
        raise AegisAPIError(
            status_code=422,
            code="INVALID_PATTERN",
            message=f"Pattern exceeds maximum allowed length of {max_length} characters.",
        )

    for match in _QUANTIFIER_RANGE_RE.finditer(pattern):
        low = int(match.group(1))
        high_str = match.group(2)
        if low > MAX_QUANTIFIER_BOUND:
            raise AegisAPIError(
                status_code=422,
                code="UNSAFE_PATTERN",
                message=f"Quantifier lower bound exceeds maximum of {MAX_QUANTIFIER_BOUND}.",
            )
        if high_str is not None and high_str != "" and int(high_str) > MAX_QUANTIFIER_BOUND:
            raise AegisAPIError(
                status_code=422,
                code="UNSAFE_PATTERN",
                message=f"Quantifier upper bound exceeds maximum of {MAX_QUANTIFIER_BOUND}.",
            )

    if len(_GROUP_OPEN_RE.findall(pattern)) > MAX_GROUPS:
        raise AegisAPIError(
            status_code=422,
            code="UNSAFE_PATTERN",
            message=f"Pattern exceeds maximum of {MAX_GROUPS} groups.",
        )
    if len(_QUANTIFIER_TOKEN_RE.findall(pattern)) > MAX_QUANTIFIERS:
        raise AegisAPIError(
            status_code=422,
            code="UNSAFE_PATTERN",
            message=f"Pattern exceeds maximum of {MAX_QUANTIFIERS} quantifiers.",
        )
    if len(_LOOKAROUND_RE.findall(pattern)) > MAX_LOOKAROUNDS:
        raise AegisAPIError(
            status_code=422,
            code="UNSAFE_PATTERN",
            message=f"Pattern exceeds maximum of {MAX_LOOKAROUNDS} lookaround assertions.",
        )

    for danger_re, reason in _REDOS_PATTERNS:
        if danger_re.search(pattern):
            raise AegisAPIError(
                status_code=422,
                code="UNSAFE_PATTERN",
                message=reason,
            )

    try:
        return re.compile(pattern)
    except re.error as exc:
        raise AegisAPIError(
            status_code=422,
            code="INVALID_PATTERN",
            message=f"Invalid regular expression: {exc}",
        ) from exc
