"""Base interface and deterministic text-normalization utilities for detectors."""

from abc import ABC, abstractmethod
import re
import unicodedata

from schemas.models import DetectionResult, SecurityEvaluationInput

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")


def contains_zero_width(text: str) -> bool:
    """Return True if the text contains invisible/zero-width obfuscation characters."""
    return bool(ZERO_WIDTH_RE.search(text))


def normalize_text(text: str) -> str:
    """Apply Unicode NFKC normalization, strip zero-width chars, and collapse whitespace."""
    if not text:
        return ""
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = ZERO_WIDTH_RE.sub("", nfkc)
    return re.sub(r"\s+", " ", stripped).strip()


class BaseDetector(ABC):
    """Abstract base class for security detectors."""

    name: str = "base_detector"

    @abstractmethod
    def detect(self, eval_input: SecurityEvaluationInput) -> DetectionResult:
        """Inspect the evaluation input and return a structured DetectionResult."""
        raise NotImplementedError
