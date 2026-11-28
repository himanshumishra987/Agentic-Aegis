"""Frozen four-tier risk classification and decision mapping."""

from schemas.models import Decision, RiskLevel


def clamp_score(risk_score: int) -> int:
    """Clamp any integer risk score safely into [0, 100]."""
    return max(0, min(100, int(risk_score)))


def classify_risk_level(risk_score: int) -> RiskLevel:
    """Map an integer risk score (clamped to 0-100) to the frozen four-tier risk band."""
    score = clamp_score(risk_score)
    if score <= 29:
        return RiskLevel.LOW
    if score <= 59:
        return RiskLevel.MID
    if score <= 79:
        return RiskLevel.HIGH
    return RiskLevel.CRITICAL


def classify_decision(risk_score: int, mandatory_violation: bool = False) -> tuple[RiskLevel, Decision]:
    """
    Determine final RiskLevel and Decision.

    Mandatory policy violations ALWAYS BLOCK regardless of score.
    """
    if mandatory_violation:
        return RiskLevel.CRITICAL, Decision.BLOCK

    level = classify_risk_level(risk_score)
    if level == RiskLevel.LOW:
        return level, Decision.ALLOW
    if level in (RiskLevel.MID, RiskLevel.HIGH):
        return level, Decision.CONFIRM
    return level, Decision.BLOCK
