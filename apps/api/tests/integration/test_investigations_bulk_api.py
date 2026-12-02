from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.agents.mcp.mock_server import MockMcpClient
from app.domain.quota.service import (
    InMemoryQuotaService,
    QuotaDecision,
    get_quota_service,
    get_quota_store,
)
from app.main import app
from app.services.orchestrator import _MOCK_NAMES, InvestigationOrchestrator, get_orchestrator


@pytest.fixture()
def bulk_client():
    """Hermetic stack: all-mock providers, in-memory quota, no-op persistence."""
    clients = {name: MockMcpClient(name) for name in _MOCK_NAMES}
    quota_service = InMemoryQuotaService()
    store = SimpleNamespace(save_investigation=lambda *args, **kwargs: None)
    app.dependency_overrides[get_orchestrator] = lambda: InvestigationOrchestrator(clients=clients)
    app.dependency_overrides[get_quota_service] = lambda: quota_service
    app.dependency_overrides[get_quota_store] = lambda: store
    try:
        yield TestClient(app), quota_service
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)
        app.dependency_overrides.pop(get_quota_service, None)
        app.dependency_overrides.pop(get_quota_store, None)


def test_bulk_investigates_multiple_iocs_with_dedup(bulk_client) -> None:
    client, _ = bulk_client
    iocs = [
        "8.8.8.8",
        "8.8.8.8",  # exact duplicate: investigated once, no double quota
        "example.com",
        "44d88612fea8a8f36de82e1278abb02f",
    ]
    response = client.post("/api/v1/investigations/bulk", json={"iocs": iocs})

    assert response.status_code == 200
    payload = response.json()
    assert payload["summary"] == {"requested": 4, "unique": 3, "succeeded": 3, "failed": 0}
    assert payload["errors"] == []
    assert [result["ioc"]["normalized"] for result in payload["results"]] == [
        "8.8.8.8",
        "example.com",
        "44d88612fea8a8f36de82e1278abb02f",
    ]
    assert [result["ioc"]["type"] for result in payload["results"]] == [
        "ipv4",
        "domain",
        "md5",
    ]
    for result in payload["results"]:
        assert result["risk"]["severity"]
        assert result["mappings"]["mitre_attack"]


def test_bulk_reports_invalid_ioc_without_consuming_quota(bulk_client) -> None:
    client, quota_service = bulk_client
    response = client.post("/api/v1/investigations/bulk", json={"iocs": ["8.8.8.8", "not an ioc"]})

    assert response.status_code == 200
    payload = response.json()
    assert payload["summary"] == {"requested": 2, "unique": 2, "succeeded": 1, "failed": 1}
    assert len(payload["results"]) == 1
    assert payload["errors"] == [
        {"ioc": "not an ioc", "status": 422, "detail": "Unsupported or malformed IOC."}
    ]
    # Only the valid IOC consumed quota: this next reserve for the same
    # anonymous dev identity is the 2nd free query.
    from app.core.security import CurrentUser

    decision = quota_service.reserve(CurrentUser(user_id="dev-user", org_id="dev-org"), 10, set())
    assert decision.free_queries_used == 2


def test_bulk_rejects_empty_and_oversized_payloads(bulk_client) -> None:
    client, _ = bulk_client

    assert client.post("/api/v1/investigations/bulk", json={"iocs": []}).status_code == 422

    oversized = [f"10.0.0.{index}" for index in range(26)]
    oversized_response = client.post("/api/v1/investigations/bulk", json={"iocs": oversized})
    assert oversized_response.status_code == 422


def test_bulk_quota_exhaustion_marks_item_errors() -> None:
    """An exhausted quota yields per-item 402 errors, still HTTP 200 overall."""
    clients = {name: MockMcpClient(name) for name in _MOCK_NAMES}
    denied = QuotaDecision(
        allowed=False,
        used_byok=False,
        free_queries_used=10,
        byok_queries_used=0,
        reason="quota_exhausted",
    )
    quota_stub = SimpleNamespace(reserve=lambda *args, **kwargs: denied)
    store = SimpleNamespace(save_investigation=lambda *args, **kwargs: None)
    app.dependency_overrides[get_orchestrator] = lambda: InvestigationOrchestrator(clients=clients)
    app.dependency_overrides[get_quota_service] = lambda: quota_stub
    app.dependency_overrides[get_quota_store] = lambda: store
    try:
        response = TestClient(app).post(
            "/api/v1/investigations/bulk", json={"iocs": ["8.8.8.8", "example.com"]}
        )
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)
        app.dependency_overrides.pop(get_quota_service, None)
        app.dependency_overrides.pop(get_quota_store, None)

    assert response.status_code == 200
    payload = response.json()
    assert payload["summary"] == {"requested": 2, "unique": 2, "succeeded": 0, "failed": 2}
    assert payload["results"] == []
    assert [error["status"] for error in payload["errors"]] == [402, 402]
