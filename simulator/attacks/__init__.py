"""Attack definitions (A01-A08).

Definitions only: these describe what an attack looks like and what the
protected path is expected to do. Detection lives in the security engine and is
verified through the gateway.
"""

from .definitions import ATTACK_SCENARIOS

__all__ = ["ATTACK_SCENARIOS"]
