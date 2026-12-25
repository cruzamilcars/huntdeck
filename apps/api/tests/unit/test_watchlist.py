import httpx
import pytest
from fastapi.testclient import TestClient

from app.agents.mcp.mock_server import MockMcpClient
from app.core.security import CurrentUser
from app.domain.ioc.parser import parse_ioc
from app.infrastructure.supabase_store import SupabaseStore
from app.main import app
from app.services.orchestrator import (
    InvestigationOrchestrator,
    get_orchestrator,
)


@pytest.fixture()
def hermetic_orchestrator():
    """Route investigations to deterministic mocks so no live API is hit."""
    clients = {
        provider_name: MockMcpClient(provider_name)
        for provider_name in (
            "mcp-virustotal",
            "mcp-rdap",
            "mcp-otx",
            "mcp-opencti",
            "mcp-misp",
        )
    }
    app.dependency_overrides[get_orchestrator] = lambda: InvestigationOrchestrator(clients=clients)
    yield
    app.dependency_overrides.pop(get_orchestrator, None)


def test_watchlist_add_list_remove(tmp_path) -> None:
    from app.infrastructure.store import SqliteStore

    store = SqliteStore(str(tmp_path / "watch.db"))
    user = CurrentUser(user_id="u1", org_id="o1")

    created = store.add_watch_item(user, parse_ioc("8.8.8.8"), note="router")
    assert created["normalized_ioc"] == "8.8.8.8"
    assert created["ioc_type"] == "ipv4"

    items = store.list_watch_items(user)
    assert len(items) == 1
    assert items[0]["note"] == "router"

    store.touch_watch_item(user, "8.8.8.8", 72, "high")
    items = store.list_watch_items(user)
    assert items[0]["last_risk_score"] == 72
    assert items[0]["last_severity"] == "high"

    assert store.remove_watch_item(user, "8.8.8.8") is True
    assert store.list_watch_items(user) == []


def test_watchlist_add_is_idempotent(tmp_path) -> None:
    from app.infrastructure.store import SqliteStore

    store = SqliteStore(str(tmp_path / "watch.db"))
    user = CurrentUser(user_id="u1", org_id="o1")

    store.add_watch_item(user, parse_ioc("8.8.8.8"))
    store.add_watch_item(user, parse_ioc("8.8.8.8"))
    assert len(store.list_watch_items(user)) == 1


def test_watchlist_drift_flags_changed_verdict(tmp_path) -> None:
    """Verdict drift: the SOC sees 'this watched domain turned' without
    opening each item. First check is never 'changed'; a stable re-check
    clears the flag."""
    from app.infrastructure.store import SqliteStore

    store = SqliteStore(str(tmp_path / "watch.db"))
    user = CurrentUser(user_id="u1", org_id="o1")
    store.add_watch_item(user, parse_ioc("evil.example"))

    items = store.list_watch_items(user)
    assert items[0]["last_severity"] is None
    assert items[0]["changed_at"] is None

    # First-ever check: nothing to compare against -> no drift.
    store.touch_watch_item(user, "evil.example", 12, "low")
    items = store.list_watch_items(user)
    assert items[0]["changed_at"] is None
    assert items[0]["previous_severity"] is None

    # Severity moved: flag with the previous verdict.
    store.touch_watch_item(user, "evil.example", 88, "critical")
    items = store.list_watch_items(user)
    assert items[0]["changed_at"] is not None
    assert items[0]["previous_severity"] == "low"
    assert items[0]["previous_score"] == 12
    assert items[0]["last_severity"] == "critical"

    # Score-only movement within the same severity is still drift.
    store.touch_watch_item(user, "evil.example", 91, "critical")
    items = store.list_watch_items(user)
    assert items[0]["changed_at"] is not None
    assert items[0]["previous_severity"] == "critical"
    assert items[0]["previous_score"] == 88

    # Stable re-check clears the badge.
    store.touch_watch_item(user, "evil.example", 91, "critical")
    items = store.list_watch_items(user)
    assert items[0]["changed_at"] is None
    assert items[0]["previous_severity"] is None
    assert items[0]["previous_score"] is None


def test_watchlist_api_change_flag(hermetic_orchestrator) -> None:
    """The list endpoint exposes a normalized ``changed`` boolean across
    stores (Supabase may not have migration 010 applied yet)."""
    client = TestClient(app)
    post = client.post("/api/v1/watchlist", json={"ioc": "9.9.9.9", "note": "drift"})
    assert post.status_code == 201
    items = client.get("/api/v1/watchlist", params={"recheck_max": 0}).json()
    target = next(item for item in items if item["normalized_ioc"] == "9.9.9.9")
    assert target["changed"] is False
    assert target["previous_severity"] is None
    assert "changed_at" in target


def test_watchlist_api_crud(hermetic_orchestrator) -> None:
    client = TestClient(app)
    for item in client.get("/api/v1/watchlist").json():
        client.delete(f"/api/v1/watchlist/{item['normalized_ioc']}")

    created = client.post("/api/v1/watchlist", json={"ioc": "example.com", "note": "campaign A"})
    assert created.status_code == 201
    assert created.json()["normalized_ioc"] == "example.com"

    listing = client.get("/api/v1/watchlist")
    assert listing.status_code == 200
    assert [row["normalized_ioc"] for row in listing.json()] == ["example.com"]

    removed = client.delete("/api/v1/watchlist/example.com")
    assert removed.status_code == 200
    assert removed.json() == {"removed": True}

    missing = client.delete("/api/v1/watchlist/example.com")
    assert missing.status_code == 404


def test_watchlist_api_rejects_unknown_ioc() -> None:
    client = TestClient(app)
    response = client.post("/api/v1/watchlist", json={"ioc": "not an ioc at all"})
    assert response.status_code == 422


def test_watchlist_recheck_runs_investigation(hermetic_orchestrator) -> None:
    client = TestClient(app)
    client.post("/api/v1/watchlist", json={"ioc": "8.8.8.8"})

    recheck = client.post("/api/v1/watchlist/8.8.8.8/recheck")
    assert recheck.status_code == 200
    body = recheck.json()
    assert body["ioc"]["normalized"] == "8.8.8.8"
    assert body["quota"]["reason"] == "watchlist_recheck"

    rows = client.get("/api/v1/watchlist").json()
    assert rows[0]["last_risk_score"] is not None
    assert rows[0]["last_severity"] == body["risk"]["severity"]

    client.delete("/api/v1/watchlist/8.8.8.8")


def test_watchlist_recheck_spends_quota(hermetic_orchestrator) -> None:
    """Recheck is a live investigation, so it must draw daily_free_quota
    exactly like POST /investigations (it used to reserve nothing: a client
    looping on the button burned the platform's provider keys for free)."""
    client = TestClient(app)
    client.post("/api/v1/watchlist", json={"ioc": "8.8.8.8"})

    recheck = client.post("/api/v1/watchlist/8.8.8.8/recheck")
    assert recheck.status_code == 200

    quota = recheck.json()["quota"]
    assert quota["free_queries_used"] >= 1
    assert quota["bucket"] in {"platform_quota", "byok"}
    assert quota["daily_free_quota"] >= quota["free_queries_used"]

    client.delete("/api/v1/watchlist/8.8.8.8")


def test_watchlist_recheck_returns_402_when_quota_exhausted(hermetic_orchestrator) -> None:
    """Exhausted quota blocks the recheck with 402 instead of spending
    upstream anyway (CWE-770, same family as the org-rotation fix #37)."""
    from types import SimpleNamespace

    from app.domain.quota.service import QuotaDecision, get_quota_service

    client = TestClient(app)
    client.post("/api/v1/watchlist", json={"ioc": "8.8.8.8"})

    denied = QuotaDecision(
        allowed=False,
        used_byok=False,
        free_queries_used=10,
        byok_queries_used=0,
        reason="quota_exhausted",
    )
    app.dependency_overrides[get_quota_service] = lambda: SimpleNamespace(
        reserve=lambda *args, **kwargs: denied
    )
    try:
        recheck = client.post("/api/v1/watchlist/8.8.8.8/recheck")
        assert recheck.status_code == 402
        assert "quota" in recheck.json()["detail"].lower()
    finally:
        app.dependency_overrides.pop(get_quota_service, None)
        client.delete("/api/v1/watchlist/8.8.8.8")


def test_watchlist_recheck_unknown_ioc_costs_no_quota(hermetic_orchestrator) -> None:
    """The item is resolved before the reservation, so a 404 still spends
    nothing (mirrors the invalid-IOC guard on POST /investigations)."""
    from types import SimpleNamespace

    from app.domain.quota.service import QuotaDecision, get_quota_service

    calls: list[object] = []
    allowed = QuotaDecision(
        allowed=True,
        used_byok=False,
        free_queries_used=1,
        byok_queries_used=0,
        reason="platform_quota",
    )

    def reserve(*args, **kwargs):
        calls.append(args)
        return allowed

    app.dependency_overrides[get_quota_service] = lambda: SimpleNamespace(reserve=reserve)
    try:
        response = TestClient(app).post("/api/v1/watchlist/1.2.3.4/recheck")
        assert response.status_code == 404
        assert calls == []
    finally:
        app.dependency_overrides.pop(get_quota_service, None)


def test_supabase_watchlist_upsert_and_remove() -> None:
    calls: list[tuple[str, str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url), request.headers.get("prefer", "")))
        if request.method == "POST":
            return httpx.Response(
                201,
                json=[
                    {
                        "id": "00000000-0000-0000-0000-000000000001",
                        "normalized_ioc": "8.8.8.8",
                        "ioc_type": "ipv4",
                        "note": None,
                    }
                ],
            )
        if request.method == "GET":
            return httpx.Response(200, json=[])
        return httpx.Response(204, json=[], headers={"content-range": "0/1"})

    transport = httpx.MockTransport(handler)
    store = SupabaseStore(
        url="https://project.supabase.co",
        service_role_key="test-service-role",
        transport=transport,
    )
    user = CurrentUser(user_id="u1", org_id="o1")

    created = store.add_watch_item(user, parse_ioc("8.8.8.8"))
    assert created["normalized_ioc"] == "8.8.8.8"

    assert store.list_watch_items(user) == []
    assert store.remove_watch_item(user, "8.8.8.8") is True

    post_path = next(path for method, path, _ in calls if method == "POST")
    post_prefer = next(prefer for method, _, prefer in calls if method == "POST")
    assert "on_conflict=org_id%2Cuser_id%2Cnormalized_ioc" in post_path
    assert "return=representation" in post_prefer
