"""Agentic Aegis — simulated agent, safe mock tools and attack harness.

This package is the *attacker/agent simulator* half of the project. It contains
no security policy of its own: the security engine belongs to Aryan and the
gateway to Shreyash. What lives here is:

* :mod:`simulator.tools` — four mock tools with hard safety boundaries.
* :mod:`simulator.agent` — a deterministic simulated agent (no LLM required).
* :mod:`simulator.attacks` — eight attack scenario definitions (A01-A08).
* :mod:`simulator.scenarios` — scenario model, registry and positive controls.
* :mod:`simulator.results` — pass/fail result representation.
* :mod:`simulator.execution` — protected and unprotected comparison paths.

Expected outcomes recorded in scenarios are *assertions to be verified through
the real gateway*. Nothing in this package may report detection or blocking
before that verification happens.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__"]
