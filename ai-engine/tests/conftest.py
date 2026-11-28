"""Shared pytest fixtures for ai-engine unit tests."""

import pytest

from engine import SecurityEngine
from schemas.models import AgentContext, PolicyConfig, SessionContext, ToolName


@pytest.fixture
def engine() -> SecurityEngine:
    return SecurityEngine()


@pytest.fixture
def standard_agent() -> AgentContext:
    return AgentContext(
        agent_id="agent-001",
        agent_name="research-assistant",
        role_name="analyst",
        allowed_tools=[
            ToolName.READ_FILE,
            ToolName.QUERY_DB,
            ToolName.HTTP_FETCH,
            ToolName.SEND_EMAIL,
        ],
        trust_tier="STANDARD",
        is_active=True,
    )


@pytest.fixture
def empty_session() -> SessionContext:
    return SessionContext(session_id="sess-001", turn_index=1)


@pytest.fixture
def default_policy() -> PolicyConfig:
    return PolicyConfig(
        policy_version=1,
        egress_domain_allowlist=["api.internal.corp", "docs.python.org"],
        file_path_allowlist=["workspace/", "reports/"],
        rules=[],
    )
