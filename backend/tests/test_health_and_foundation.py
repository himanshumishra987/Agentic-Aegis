"""Foundation tests for /health, OpenAPI docs, error envelope, and auth fail-closed behavior."""

import pytest
from fastapi.testclient import TestClient

from app.core.errors import AegisAPIError
from app.models import Base
from app.tools.executor import ProtectedToolExecutor


def test_health_endpoint_returns_ok(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["database_connected"] is True
    assert body["environment"] == "test"
    assert "X-Request-ID" in response.headers


def test_health_endpoint_returns_503_when_db_unavailable(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.api.health.check_db_health", lambda: False)
    response = client.get("/health")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["database_connected"] is False


def test_openapi_schema_and_docs_accessible(client: TestClient) -> None:
    openapi_resp = client.get("/openapi.json")
    assert openapi_resp.status_code == 200
    schema = openapi_resp.json()
    paths = schema["paths"]
    assert "/health" in paths
    for expected_path in (
        "/api/v1/auth/dashboard/login",
        "/api/v1/auth/dashboard/me",
        "/api/v1/agents",
        "/api/v1/agents/{agent_id}/keys",
        "/api/v1/scan",
        "/api/v1/tool-requests",
        "/api/v1/approvals/pending",
        "/api/v1/approvals/{request_id}",
        "/api/v1/audit/events",
        "/api/v1/dashboard/stats",
        "/api/v1/system/status",
        "/api/v1/system/kill-switch",
        "/api/v1/system/mode",
        "/api/v1/rules",
        "/api/v1/rules/test",
        "/api/v1/simulator/attack-suite/run",
    ):
        assert expected_path in paths

    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 200


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/v1/auth/dashboard/me"),
        ("POST", "/api/v1/scan"),
        ("POST", "/api/v1/tool-requests"),
        ("GET", "/api/v1/approvals/pending"),
        ("POST", "/api/v1/approvals/req_123"),
        ("GET", "/api/v1/audit/events"),
        ("GET", "/api/v1/agents"),
        ("GET", "/api/v1/dashboard/stats"),
        ("GET", "/api/v1/system/status"),
        ("GET", "/api/v1/rules"),
    ],
)
def test_protected_v1_endpoints_fail_closed_without_auth(
    client: TestClient, method: str, path: str
) -> None:
    response = client.request(method, path)
    assert response.status_code in (401, 422)
    body = response.json()
    assert "error" in body
    assert body["error"]["request_id"].startswith("req_")


def test_unknown_route_returns_standard_404_envelope(client: TestClient) -> None:
    response = client.get("/api/v1/nonexistent")
    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "NOT_FOUND"
    assert body["error"]["request_id"]


def test_orm_models_registered_and_executor_gate_intact() -> None:
    assert len(Base.metadata.tables) == 11
    executor = ProtectedToolExecutor()
    with pytest.raises(AegisAPIError) as exc_exec:
        executor.execute_protected("read_file")
    assert exc_exec.value.status_code == 501
