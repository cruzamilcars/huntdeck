"""Idempotency-Key en POST /investigations/bulk.

Un retry de red en un bulk de 25 IOCs re-ejecutaba la fan-out OSINT
completa y quemaba la cuota diaria del caller otra vez: el dedup de #32
es DENTRO del batch, no entre requests. Con Idempotency-Key, el retry
reproduce la respuesta original (X-Idempotent-Replay: true) sin tocar
cuota ni providers. Patron Stripe; scope por identidad del caller.
"""

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.agents.mcp.mock_server import MockMcpClient
from app.domain.quota.service import InMemoryQuotaService
from app.main import app
from app.services.idempotency import IdempotencyStore
from app.services.orchestrator import _MOCK_NAMES, InvestigationOrchestrator, get_orchestrator
from app.domain.quota.service import get_quota_service, get_quota_store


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


def _used_quota(quota_service: InMemoryQuotaService) -> int:
    """Cuota libre consumida por la identidad dev SIN reservar una extra
    (el reserve del propio servicio consumiria y falsearia el conteo)."""
    from datetime import UTC, datetime

    key = ("dev-org", "dev-user", datetime.now(UTC).date())
    return quota_service._usage.get(key, {}).get("free", 0)


def test_idempotent_replay_does_not_reconsume_quota(bulk_client) -> None:
    """El retry con la misma key reproduce la respuesta SIN re-ejecutar:
    la cuota usada queda en la del primer request y el body es identico."""
    client, quota_service = bulk_client
    headers = {"Idempotency-Key": "retry-batch-001"}

    first = client.post(
        "/api/v1/investigations/bulk", json={"iocs": ["8.8.8.8", "example.com"]}, headers=headers
    )
    assert first.status_code == 200
    assert "X-Idempotent-Replay" not in first.headers
    used_after_first = _used_quota(quota_service)
    assert used_after_first == 2

    second = client.post(
        "/api/v1/investigations/bulk", json={"iocs": ["8.8.8.8", "example.com"]}, headers=headers
    )
    assert second.status_code == 200
    assert second.headers["X-Idempotent-Replay"] == "true"
    assert second.json() == first.json(), "el replay debe ser la respuesta original"
    # El retry NO re-ejecuto la fan-out: la cuota no se muevo.
    assert _used_quota(quota_service) == used_after_first


def test_distinct_keys_execute_twice(bulk_client) -> None:
    """Keys distintas = requests distintos: cada uno consume cuota."""
    client, quota_service = bulk_client
    first = client.post(
        "/api/v1/investigations/bulk",
        json={"iocs": ["8.8.8.8"]},
        headers={"Idempotency-Key": "batch-a"},
    )
    second = client.post(
        "/api/v1/investigations/bulk",
        json={"iocs": ["1.1.1.1"]},
        headers={"Idempotency-Key": "batch-b"},
    )
    assert first.status_code == 200 and second.status_code == 200
    assert "X-Idempotent-Replay" not in second.headers
    assert _used_quota(quota_service) == 2


def test_no_key_keeps_current_behavior(bulk_client) -> None:
    """Sin header, el comportamiento es el de siempre (sin replay cache)."""
    client, quota_service = bulk_client
    first = client.post("/api/v1/investigations/bulk", json={"iocs": ["8.8.8.8"]})
    second = client.post("/api/v1/investigations/bulk", json={"iocs": ["8.8.8.8"]})
    assert first.status_code == 200 and second.status_code == 200
    assert "X-Idempotent-Replay" not in second.headers
    assert _used_quota(quota_service) == 2


def test_key_length_enforced(bulk_client) -> None:
    """Key vacia o > 128 chars: 400, sin entrar al bulk."""
    client, _ = bulk_client
    empty = client.post(
        "/api/v1/investigations/bulk", json={"iocs": ["8.8.8.8"]}, headers={"Idempotency-Key": "  "}
    )
    assert empty.status_code == 400
    too_long = client.post(
        "/api/v1/investigations/bulk",
        json={"iocs": ["8.8.8.8"]},
        headers={"Idempotency-Key": "k" * 129},
    )
    assert too_long.status_code == 400


def test_idempotency_store_expiry_and_scope() -> None:
    """Unit del store: TTL expira, scope (identity, key) separa callers y el
    techo de entradas se mantiene (barrido + eviction del mas viejo)."""
    from datetime import UTC, datetime, timedelta

    store = IdempotencyStore()
    store.put("u1:o1", "k1", 200, b"first")
    assert store.get("u1:o1", "k1") == (200, b"first")
    # Scope: otra identidad con la misma key -> miss.
    assert store.get("u2:o1", "k1") is None

    # TTL: entrar manualmente una entrada vieja y verificar expiracion.
    with store._lock:
        store._entries[("u1:o1", "old")] = (200, b"old", datetime.now(UTC) - timedelta(hours=25))
    assert store.get("u1:o1", "old") is None

    # Techo: llenar con keys nuevas y verificar que el dict no crece sin techo.
    store2 = IdempotencyStore()
    for i in range(1100):
        store2.put(f"u{i}", "k", 200, b"x")
    assert len(store2._entries) <= 1024
    # La entrada mas vieja salio; las ultimas siguen.
    assert store2.get("u0", "k") is None
    assert store2.get("u1099", "k") == (200, b"x")
