"""History search filters: server-side q (substring, case-insensitive) and
severity, so large histories page correctly instead of filtering the
current page client-side."""

from fastapi.testclient import TestClient

from app.core.security import CurrentUser
from app.domain.ioc.types import IocType, ParsedIoc
from app.infrastructure.store import SqliteStore
from app.schemas.investigation import InvestigationResponse, RiskSummary


def _response(ioc: str, severity: str, score: int) -> InvestigationResponse:
    return InvestigationResponse(
        ioc=ParsedIoc(raw=ioc, normalized=ioc, type=IocType.DOMAIN),
        risk=RiskSummary(score=score, severity=severity),  # type: ignore[arg-type]
        modules={},
        mappings={},
        sources=["mock"],
        mcp_servers_queried=["mock"],
        used_byok=False,
        quota={"reason": "platform_quota"},
    )


def _seeded(tmp_path) -> tuple[SqliteStore, CurrentUser]:
    store = SqliteStore(str(tmp_path / "hist.db"))
    user = CurrentUser(user_id="u1", org_id="o1")
    store.save_investigation(user, _response("evil.example", "critical", 90))
    store.save_investigation(user, _response("good.example", "low", 10))
    store.save_investigation(user, _response("evil-cdn.test", "high", 70))
    return store, user


def test_history_query_substring_case_insensitive(tmp_path) -> None:
    store, user = _seeded(tmp_path)
    rows = store.list_investigations(user, query="EVIL")
    assert {r["normalized_ioc"] for r in rows} == {"evil.example", "evil-cdn.test"}


def test_history_severity_filter(tmp_path) -> None:
    store, user = _seeded(tmp_path)
    rows = store.list_investigations(user, severity="low")
    assert [r["normalized_ioc"] for r in rows] == ["good.example"]


def test_history_query_and_severity_combine(tmp_path) -> None:
    store, user = _seeded(tmp_path)
    rows = store.list_investigations(user, query="evil", severity="high")
    assert [r["normalized_ioc"] for r in rows] == ["evil-cdn.test"]


def test_history_query_wildcards_are_literal(tmp_path) -> None:
    store, user = _seeded(tmp_path)
    # % y _ del usuario no deben comportarse como comodines SQL.
    assert store.list_investigations(user, query="%") == []
    assert store.list_investigations(user, query="_vil") == []


def test_history_filters_scoped_by_user(tmp_path) -> None:
    store, user = _seeded(tmp_path)
    other = CurrentUser(user_id="u2", org_id="o1")
    assert store.list_investigations(other, query="evil") == []


def test_history_count_matches_filters(tmp_path) -> None:
    store, user = _seeded(tmp_path)
    assert store.count_investigations(user) == 3
    assert store.count_investigations(user, query="evil") == 2
    assert store.count_investigations(user, severity="low") == 1
    assert store.count_investigations(user, query="evil", severity="high") == 1
    assert store.count_investigations(user, query="nope") == 0


def test_history_route_accepts_filters(tmp_path, monkeypatch) -> None:
    from app.domain.quota import service as quota_service
    from app.main import app

    # La ruta corre con la identidad dev (sin JWT ni Supabase en tests):
    # _default_dev_user/org = "dev-user"/"dev-org". Sembrar bajo esa
    # identidad + override del store global que usa la Depends.
    store = SqliteStore(str(tmp_path / "hist-route.db"))
    dev = CurrentUser(user_id="dev-user", org_id="dev-org")
    store.save_investigation(dev, _response("evil.example", "critical", 90))
    store.save_investigation(dev, _response("evil-cdn.test", "high", 70))
    monkeypatch.setattr(quota_service, "_quota_store", store)
    monkeypatch.setattr(quota_service, "_quota_service", object())
    client = TestClient(app)

    ok = client.get("/api/v1/investigations/history", params={"q": "evil", "severity": "critical"})
    assert ok.status_code == 200
    assert [r["normalized_ioc"] for r in ok.json()] == ["evil.example"]
    assert ok.headers["X-Total-Count"] == "1"
    assert ok.headers["X-Has-Next"] == "false"

    paged = client.get(
        "/api/v1/investigations/history", params={"q": "evil", "limit": 1, "offset": 0}
    )
    assert paged.headers["X-Total-Count"] == "2"
    assert paged.headers["X-Has-Next"] == "true"

    bad = client.get("/api/v1/investigations/history", params={"severity": "banana"})
    assert bad.status_code == 422
