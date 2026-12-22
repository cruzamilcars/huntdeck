from fastapi.testclient import TestClient

from app.core.security import hash_api_key
from app.infrastructure.store import SqliteStore


def test_api_key_expiry(tmp_path) -> None:
    """Expired keys are rejected fail-closed; future/no expiry still work."""
    from datetime import UTC, datetime, timedelta

    store = SqliteStore(str(tmp_path / "keys-exp.db"))
    past = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    future = (datetime.now(UTC) + timedelta(days=30)).isoformat()

    store.create_api_key("expired", "o1", hash_api_key("hd_old"), expires_at=past)
    store.create_api_key("valid", "o1", hash_api_key("hd_new"), expires_at=future)
    store.create_api_key("forever", "o1", hash_api_key("hd_forever"))

    assert store.verify_api_key(hash_api_key("hd_old")) is None
    assert store.verify_api_key(hash_api_key("hd_new")) == "o1"
    assert store.verify_api_key(hash_api_key("hd_forever")) == "o1"

    rows = {r["name"]: r for r in store.list_api_keys()}
    assert rows["expired"]["expires_at"] == past
    assert rows["forever"]["expires_at"] is None


def test_api_key_crud_and_verification(tmp_path) -> None:
    store = SqliteStore(str(tmp_path / "keys.db"))

    key_id = store.create_api_key("ci-bot", "o1", hash_api_key("hd_secret-token"))
    assert key_id == 1

    rows = store.list_api_keys()
    assert len(rows) == 1
    assert rows[0]["name"] == "ci-bot"
    assert rows[0]["enabled"] == 1

    assert store.verify_api_key(hash_api_key("hd_secret-token")) == "o1"
    assert store.verify_api_key(hash_api_key("hd_wrong")) is None

    assert store.revoke_api_key(key_id) is True
    assert store.verify_api_key(hash_api_key("hd_secret-token")) is None
    assert store.revoke_api_key(key_id) is False


def test_api_key_org_binding_beats_header(tmp_path, monkeypatch) -> None:
    """CWE-639: una llave de la org A + header X-Org-Id de la org B NO debe
    leer la org B. El org efectivo siempre es el binding de la llave."""
    from fastapi.testclient import TestClient

    from app.core.security import CurrentUser
    from app.domain.quota import service as quota_service
    from app.domain.quota.service import get_quota_store as _original
    from app.infrastructure.store import SqliteStore

    store = SqliteStore(str(tmp_path / "keys-org.db"))
    store.create_api_key("ci-bot", "org-a", hash_api_key("hd_key-a"))

    # Filas en dos orgs bajo la identidad de servicio que usara la llave
    # (el listado filtra por org AND user_id): con el codigo buggy, el
    # header escondido hacia ver la fila de la org victima.
    user_a = CurrentUser(user_id="svc-api-key", org_id="org-a")
    user_victim = CurrentUser(user_id="svc-api-key", org_id="org-victim")
    store.save_investigation(user_a, _response_for_org("1.1.1.1"))
    store.save_investigation(user_victim, _response_for_org("2.2.2.2"))

    # Cubrir ambas vias de acceso al store: el import tardio de security.py
    # (attr del modulo) y la Depends de las rutas (objeto original).
    monkeypatch.setattr(quota_service, "get_quota_store", lambda: store)
    monkeypatch.setattr(quota_service, "_quota_service", object())
    monkeypatch.setattr(quota_service, "_quota_store", store)
    __import__("app.main", fromlist=["app"]).app.dependency_overrides[_original] = lambda: store

    try:
        client = TestClient(__import__("app.main", fromlist=["app"]).app)
        response = client.get(
            "/api/v1/investigations/history",
            headers={"X-API-Key": "hd_key-a", "X-Org-Id": "org-victim"},
        )
        assert response.status_code == 200
        rows = response.json()
        assert rows, "debe ver sus propias filas"
        # Solo datos de la org ligada a la llave, nunca los de la org victima.
        assert all(row["normalized_ioc"] == "1.1.1.1" for row in rows)
    finally:
        __import__("app.main", fromlist=["app"]).app.dependency_overrides.pop(_original, None)


def _response_for_org(ioc: str):
    from app.schemas.investigation import InvestigationResponse, RiskSummary

    return InvestigationResponse(
        ioc={"raw": ioc, "normalized": ioc, "type": "ipv4"},
        risk=RiskSummary(score=10, severity="low"),
        modules={},
        mappings={},
        sources=["mock"],
        mcp_servers_queried=["mock"],
        used_byok=False,
        quota={"reason": "platform_quota"},
    )


def test_api_key_grant_http_access(tmp_path, monkeypatch) -> None:
    from app.domain.quota import service as quota_service
    from app.infrastructure.store import SqliteStore

    store = SqliteStore(str(tmp_path / "keys.db"))
    key_id = store.create_api_key("ci-bot", "o1", hash_api_key("hd_secret-token"))
    assert key_id == 1

    monkeypatch.setattr(quota_service, "_quota_service", object())
    monkeypatch.setattr(quota_service, "_quota_store", store)

    client = TestClient(__import__("app.main", fromlist=["app"]).app)

    authorized = client.get(
        "/api/v1/investigations/history", headers={"X-API-Key": "hd_secret-token"}
    )
    assert authorized.status_code == 200

    rejected = client.get("/api/v1/investigations/history", headers={"X-API-Key": "hd_wrong"})
    assert rejected.status_code == 401

    dev = client.get("/api/v1/investigations/history")
    assert dev.status_code == 200
    assert dev.json() == []


def test_api_key_works_as_bearer_token(tmp_path, monkeypatch) -> None:
    from app.domain.quota import service as quota_service
    from app.infrastructure.store import SqliteStore

    store = SqliteStore(str(tmp_path / "keys.db"))
    store.create_api_key("ci-bot", "o1", hash_api_key("hd_secret-token"))

    monkeypatch.setattr(quota_service, "_quota_service", object())
    monkeypatch.setattr(quota_service, "_quota_store", store)

    client = TestClient(__import__("app.main", fromlist=["app"]).app)

    response = client.get(
        "/api/v1/investigations/history",
        headers={"Authorization": "Bearer hd_secret-token"},
    )
    assert response.status_code == 200
