"""Fail-closed auth gate: a deployment without SUPABASE_JWT_SECRET must not
silently open authenticated routes (the old fail-open behavior). Local dev
opts in explicitly with ALLOW_DEV_AUTH=1."""

import pytest
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.main import app


@pytest.fixture()
def fresh_settings():
    """Re-read Settings from the environment before and after each test."""
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_dev_auth_fails_closed_without_opt_in(monkeypatch, fresh_settings):
    monkeypatch.delenv("SUPABASE_JWT_SECRET", raising=False)
    monkeypatch.delenv("ALLOW_DEV_AUTH", raising=False)
    get_settings.cache_clear()

    client = TestClient(app)
    response = client.get("/api/v1/investigations/history")

    assert response.status_code == 503
    detail = response.json()["detail"]
    assert "SUPABASE_JWT_SECRET" in detail
    assert "ALLOW_DEV_AUTH" in detail


def test_dev_auth_explicit_opt_in_keeps_local_workflow(monkeypatch, fresh_settings):
    monkeypatch.delenv("SUPABASE_JWT_SECRET", raising=False)
    monkeypatch.setenv("ALLOW_DEV_AUTH", "1")
    get_settings.cache_clear()

    client = TestClient(app)
    response = client.get("/api/v1/investigations/history")

    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_jwt_secret_set_rejects_invalid_bearer(monkeypatch, fresh_settings):
    monkeypatch.setenv("SUPABASE_JWT_SECRET", "test-secret")
    get_settings.cache_clear()

    client = TestClient(app)
    response = client.get(
        "/api/v1/investigations/history",
        headers={"Authorization": "Bearer not-a-real-jwt"},
    )

    assert response.status_code == 401


def test_api_key_path_independent_of_dev_flag(monkeypatch, fresh_settings):
    """Service keys (X-API-Key) resolve through the real store singleton and
    must keep working regardless of the dev-auth flag."""
    import secrets as pysecrets

    from app.core.security import hash_api_key
    from app.domain.quota.service import get_quota_store

    monkeypatch.setenv("ALLOW_DEV_AUTH", "0")
    monkeypatch.delenv("SUPABASE_JWT_SECRET", raising=False)
    get_settings.cache_clear()

    store = get_quota_store()
    # Unique per run: the dev store persists and key_hash is UNIQUE.
    live_key = f"live-key-{pysecrets.token_hex(8)}"
    key_id = store.create_api_key(f"triage-{pysecrets.token_hex(4)}", "o1", hash_api_key(live_key))
    try:
        client = TestClient(app)
        ok = client.get("/api/v1/investigations/history", headers={"X-API-Key": live_key})
        bad = client.get("/api/v1/investigations/history", headers={"X-API-Key": "wrong-key"})
        assert ok.status_code == 200
        assert bad.status_code == 401
    finally:
        store.revoke_api_key(key_id)
