"""Idempotency-Key en POST /export/bulk (STIX bulk).

El export bulk STIX investiga los IOCs con cuota (mismas semanticas que el
bulk): un retry de un SOAR que re-descarga el bundle quemaba cuota otra
vez. Con la key, el retry reproduce el bundle sin re-ejecutar la fan-out.
"""

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.agents.mcp.mock_server import MockMcpClient
from app.domain.quota.service import InMemoryQuotaService
from app.main import app
from app.services.orchestrator import _MOCK_NAMES, InvestigationOrchestrator, get_orchestrator
from app.domain.quota.service import get_quota_service, get_quota_store


@pytest.fixture()
def stix_client():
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


def _used_quota(quota_service: InMemoryQuotaService) -> int:
    from datetime import UTC, datetime

    key = ("dev-org", "dev-user", datetime.now(UTC).date())
    return quota_service._usage.get(key, {}).get("free", 0)


def test_stix_bulk_replay_does_not_reconsume_quota(stix_client) -> None:
    client, quota_service = stix_client
    headers = {"Idempotency-Key": "stix-retry-001"}

    first = client.post(
        "/api/v1/investigations/export/bulk",
        json={"iocs": ["8.8.8.8", "evil.example"]},
        headers=headers,
    )
    assert first.status_code == 200, first.text
    assert "X-Idempotent-Replay" not in first.headers
    used_after_first = _used_quota(quota_service)
    assert used_after_first == 2

    second = client.post(
        "/api/v1/investigations/export/bulk",
        json={"iocs": ["8.8.8.8", "evil.example"]},
        headers=headers,
    )
    assert second.status_code == 200
    assert second.headers["X-Idempotent-Replay"] == "true"
    assert second.content == first.content, "el replay debe ser el bundle original"
    assert _used_quota(quota_service) == used_after_first, "el retry no debe consumir cuota"


def test_stix_bulk_distinct_keys_execute_twice(stix_client) -> None:
    client, quota_service = stix_client
    first = client.post(
        "/api/v1/investigations/export/bulk",
        json={"iocs": ["8.8.8.8"]},
        headers={"Idempotency-Key": "stix-a"},
    )
    second = client.post(
        "/api/v1/investigations/export/bulk",
        json={"iocs": ["1.1.1.1"]},
        headers={"Idempotency-Key": "stix-b"},
    )
    assert first.status_code == 200 and second.status_code == 200
    assert "X-Idempotent-Replay" not in second.headers
    assert _used_quota(quota_service) == 2


def test_stix_bulk_no_key_keeps_current_behavior(stix_client) -> None:
    client, quota_service = stix_client
    for _ in range(2):
        r = client.post("/api/v1/investigations/export/bulk", json={"iocs": ["8.8.8.8"]})
        assert r.status_code == 200
    assert _used_quota(quota_service) == 2, "sin key cada export consume cuota (como siempre)"
