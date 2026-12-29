"""Idempotency-Key en POST /investigations (single).

Extension de #48 (bulk) al endpoint single: el retry de un IOC
re-ejecutaba la fan-out OSINT y quemaba cuota otra vez. Con la key, el
retry reproduce la respuesta original (X-Idempotent-Replay: true). El
scope incluye el endpoint: la respuesta de un bulk nunca se reproduce
en un single aunque el cliente reutilice la key (shapes distintas).
"""

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.agents.mcp.mock_server import MockMcpClient
from app.domain.quota.service import InMemoryQuotaService
from app.main import app
from app.services.orchestrator import _MOCK_NAMES, InvestigationOrchestrator, get_orchestrator
from app.domain.quota.service import get_quota_service, get_quota_store


def _used_quota(quota_service: InMemoryQuotaService) -> int:
    """Cuota libre consumida por la identidad dev SIN reservar una extra."""
    from datetime import UTC, datetime

    key = ("dev-org", "dev-user", datetime.now(UTC).date())
    return quota_service._usage.get(key, {}).get("free", 0)


@pytest.fixture()
def single_client():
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


def test_single_replay_does_not_reconsume_quota(single_client) -> None:
    client, quota_service = single_client
    headers = {"Idempotency-Key": "single-retry-001"}

    first = client.post("/api/v1/investigations", json={"ioc": "8.8.8.8"}, headers=headers)
    assert first.status_code == 200
    assert "X-Idempotent-Replay" not in first.headers
    used_after_first = _used_quota(quota_service)
    assert used_after_first == 1

    second = client.post("/api/v1/investigations", json={"ioc": "8.8.8.8"}, headers=headers)
    assert second.status_code == 200
    assert second.headers["X-Idempotent-Replay"] == "true"
    assert second.json() == first.json(), "el replay debe ser la respuesta original"
    assert _used_quota(quota_service) == used_after_first, "el retry no debe consumir cuota"


def test_single_distinct_keys_execute_twice(single_client) -> None:
    client, quota_service = single_client
    first = client.post(
        "/api/v1/investigations", json={"ioc": "8.8.8.8"}, headers={"Idempotency-Key": "a"}
    )
    second = client.post(
        "/api/v1/investigations", json={"ioc": "1.1.1.1"}, headers={"Idempotency-Key": "b"}
    )
    assert first.status_code == 200 and second.status_code == 200
    assert "X-Idempotent-Replay" not in second.headers
    assert _used_quota(quota_service) == 2


def test_single_key_invalid_returns_400_without_quota(single_client) -> None:
    client, quota_service = single_client
    empty = client.post(
        "/api/v1/investigations", json={"ioc": "8.8.8.8"}, headers={"Idempotency-Key": "  "}
    )
    assert empty.status_code == 400
    too_long = client.post(
        "/api/v1/investigations",
        json={"ioc": "8.8.8.8"},
        headers={"Idempotency-Key": "k" * 129},
    )
    assert too_long.status_code == 400
    assert _used_quota(quota_service) == 0


def test_cross_endpoint_key_does_not_cross_replay(single_client) -> None:
    """La misma key usada en bulk y luego en single NO reproduce la respuesta
    del bulk (shapes distintas): el scope incluye el endpoint."""
    client, quota_service = single_client
    headers = {"Idempotency-Key": "shared-key"}
    bulk = client.post("/api/v1/investigations/bulk", json={"iocs": ["8.8.8.8"]}, headers=headers)
    assert bulk.status_code == 200
    used_before = _used_quota(quota_service)

    single = client.post("/api/v1/investigations", json={"ioc": "1.1.1.1"}, headers=headers)
    assert single.status_code == 200
    assert "X-Idempotent-Replay" not in single.headers, single.headers
    # El single ejecuto de verdad (consumio cuota propia).
    assert _used_quota(quota_service) > used_before
