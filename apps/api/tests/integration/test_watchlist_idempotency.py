"""Idempotency-Key en POST /watchlist/{ioc}/recheck.

Extension de #48/#49 al tercer endpoint que consume cuota: el recheck de un
item de la watchlist reserva cuota diaria y ejecuta la fan-out OSINT
completa (#41) — un retry de red lo re-ejecutaba y quemaba cuota otra vez.
Con la key, el retry reproduce la respuesta original. Scope propio
("recheck") para no cruzar shapes con bulk/single.
"""

import pytest
from fastapi.testclient import TestClient

from app.agents.mcp.mock_server import MockMcpClient
from app.core.security import CurrentUser
from app.domain.quota.service import InMemoryQuotaService
from app.main import app
from app.services.orchestrator import _MOCK_NAMES, InvestigationOrchestrator, get_orchestrator
from app.domain.quota.service import get_quota_service, get_quota_store
from app.infrastructure.store import SqliteStore


@pytest.fixture()
def recheck_client(tmp_path):
    clients = {name: MockMcpClient(name) for name in _MOCK_NAMES}
    quota_service = InMemoryQuotaService()
    store = SqliteStore(str(tmp_path / "watch.db"))
    user = CurrentUser(user_id="dev-user", org_id="dev-org")
    store.add_watch_item(
        user,
        __import__("app.domain.ioc.parser", fromlist=["parse_ioc"]).parse_ioc("8.8.8.8"),
        note="router",
    )
    app.dependency_overrides[get_orchestrator] = lambda: InvestigationOrchestrator(clients=clients)
    app.dependency_overrides[get_quota_service] = lambda: quota_service
    app.dependency_overrides[get_quota_store] = lambda: store
    try:
        yield TestClient(app), quota_service, store, user
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)
        app.dependency_overrides.pop(get_quota_service, None)
        app.dependency_overrides.pop(get_quota_store, None)


def _used_quota(quota_service: InMemoryQuotaService) -> int:
    from datetime import UTC, datetime

    key = ("dev-org", "dev-user", datetime.now(UTC).date())
    return quota_service._usage.get(key, {}).get("free", 0)


def _recheck(client: TestClient, headers: dict | None = None):
    return client.post(
        "/api/v1/watchlist/8.8.8.8/recheck",
        headers=headers or {},
    )


def test_recheck_replay_does_not_reconsume_quota(recheck_client) -> None:
    client, quota_service, _, _ = recheck_client
    headers = {"Idempotency-Key": "recheck-retry-001"}

    first = _recheck(client, headers)
    assert first.status_code == 200, first.text
    assert "X-Idempotent-Replay" not in first.headers
    used_after_first = _used_quota(quota_service)
    assert used_after_first == 1

    second = _recheck(client, headers)
    assert second.status_code == 200
    assert second.headers["X-Idempotent-Replay"] == "true"
    assert second.json() == first.json(), "el replay debe ser la respuesta original"
    assert _used_quota(quota_service) == used_after_first, "el retry no debe consumir cuota"


def test_recheck_distinct_keys_execute_twice(recheck_client) -> None:
    client, quota_service, _, _ = recheck_client
    first = _recheck(client, {"Idempotency-Key": "rc-a"})
    second = _recheck(client, {"Idempotency-Key": "rc-b"})
    assert first.status_code == 200 and second.status_code == 200
    assert "X-Idempotent-Replay" not in second.headers
    assert _used_quota(quota_service) == 2


def test_recheck_key_invalid_returns_400(recheck_client) -> None:
    client, quota_service, _, _ = recheck_client
    empty = _recheck(client, {"Idempotency-Key": "  "})
    assert empty.status_code == 400
    too_long = _recheck(client, {"Idempotency-Key": "k" * 129})
    assert too_long.status_code == 400
    assert _used_quota(quota_service) == 0


def test_recheck_cross_endpoint_key_does_not_cross_replay(recheck_client) -> None:
    """La misma key usada en single y luego en recheck NO reproduce la
    respuesta del single (shapes y semantica distintas: el recheck ademas
    toca el watch item)."""
    client, quota_service, _, _ = recheck_client
    headers = {"Idempotency-Key": "shared-rc"}
    single = client.post("/api/v1/investigations", json={"ioc": "8.8.8.8"}, headers=headers)
    assert single.status_code == 200
    used_before = _used_quota(quota_service)

    recheck = _recheck(client, headers)
    assert recheck.status_code == 200
    assert "X-Idempotent-Replay" not in recheck.headers
    assert _used_quota(quota_service) > used_before
