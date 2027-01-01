"""Idempotency-Key en POST /investigations/bulk/text.

El endpoint hermano del bulk JSON (#48): parsea texto pegado server-side y
ejecuta la misma fan-out OSINT. Sin idempotencia, un retry de un SIEM que
manda texto pegado quemaba cuota otra vez. Scope propio ("bulk-text") para
no cruzar con el bulk JSON (el shape lleva ``truncated`` extra).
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
def bulk_text_client():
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


def test_bulk_text_replay_does_not_reconsume_quota(bulk_text_client) -> None:
    client, quota_service = bulk_text_client
    headers = {"Idempotency-Key": "bulk-text-retry-001"}

    first = client.post(
        "/api/v1/investigations/bulk/text",
        json={"text": "8.8.8.8\nevil.example"},
        headers=headers,
    )
    assert first.status_code == 200, first.text
    assert "X-Idempotent-Replay" not in first.headers
    assert first.json()["truncated"] is False
    used_after_first = _used_quota(quota_service)
    assert used_after_first == 2

    second = client.post(
        "/api/v1/investigations/bulk/text",
        json={"text": "8.8.8.8\nevil.example"},
        headers=headers,
    )
    assert second.status_code == 200
    assert second.headers["X-Idempotent-Replay"] == "true"
    assert second.json() == first.json(), "el replay debe ser la respuesta original"
    assert _used_quota(quota_service) == used_after_first, "el retry no debe consumir cuota"


def test_bulk_text_distinct_keys_execute_twice(bulk_text_client) -> None:
    client, quota_service = bulk_text_client
    first = client.post(
        "/api/v1/investigations/bulk/text",
        json={"text": "8.8.8.8"},
        headers={"Idempotency-Key": "bt-a"},
    )
    second = client.post(
        "/api/v1/investigations/bulk/text",
        json={"text": "1.1.1.1"},
        headers={"Idempotency-Key": "bt-b"},
    )
    assert first.status_code == 200 and second.status_code == 200
    assert "X-Idempotent-Replay" not in second.headers
    assert _used_quota(quota_service) == 2


def test_bulk_text_truncated_flag_preserved_in_replay(bulk_text_client) -> None:
    """El truncated del parse server-side viaja en el replay (el save es del
    result final, con el flag seteado)."""
    client, quota_service = bulk_text_client
    many = "\n".join(f"host{i}.example" for i in range(30))  # > 25: truncado
    headers = {"Idempotency-Key": "bt-trunc"}

    first = client.post("/api/v1/investigations/bulk/text", json={"text": many}, headers=headers)
    assert first.status_code == 200
    assert first.json()["truncated"] is True

    second = client.post("/api/v1/investigations/bulk/text", json={"text": many}, headers=headers)
    assert second.status_code == 200
    assert second.headers["X-Idempotent-Replay"] == "true"
    assert second.json()["truncated"] is True


def test_bulk_text_empty_422_not_saved(bulk_text_client) -> None:
    """El 422 de texto sin IOCs no se guarda para replay (reintentar con
    texto corregido y la misma key debe ejecutar de verdad)."""
    client, quota_service = bulk_text_client
    headers = {"Idempotency-Key": "bt-empty"}

    bad = client.post("/api/v1/investigations/bulk/text", json={"text": "  \n  "}, headers=headers)
    assert bad.status_code == 422

    good = client.post(
        "/api/v1/investigations/bulk/text", json={"text": "8.8.8.8"}, headers=headers
    )
    assert good.status_code == 200, "el reintento con texto corregido y la misma key debe ejecutar"
    assert "X-Idempotent-Replay" not in good.headers
