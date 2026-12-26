"""Auth de servicio contra el store Supabase (el 500 que cierra #44).

Con SUPABASE_URL activo, ``get_quota_store()`` devuelve un SupabaseStore.
Antes de #44 ese store no implementaba ``verify_api_key``: cada request con
``X-API-Key`` (REST) o Bearer de servicio (MCP) explotaba en
``AttributeError`` -> 500, roto en el unico modo de produccion. Estos tests
recorren el camino completo (Depends(get_current_user) -> quota store ->
verify_api_key) con PostgREST simulado por MockTransport.
"""

import httpx
from fastapi.testclient import TestClient

from app.core.security import hash_api_key
from app.domain.quota import service as quota_service
from app.infrastructure.supabase_store import SupabaseStore

_LIVE = "hd_live-key"


def _store() -> SupabaseStore:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/rest/v1/service_api_keys":
            if request.method == "PATCH":  # touch de last_used_at
                return httpx.Response(204)
            if request.url.params.get("key_hash") == f"eq.{hash_api_key(_LIVE)}":
                return httpx.Response(200, json=[{"org_id": "org-1"}])
            return httpx.Response(200, json=[])
        if path == "/rest/v1/investigations":
            return httpx.Response(200, json=[])
        return httpx.Response(404, json={"message": "not found"})

    return SupabaseStore(
        url="https://project.supabase.co",
        service_role_key="test-service-role",
        transport=httpx.MockTransport(handler),
    )


def _client(monkeypatch) -> TestClient:
    monkeypatch.setattr(quota_service, "_quota_service", object())
    monkeypatch.setattr(quota_service, "_quota_store", _store())
    app = __import__("app.main", fromlist=["app"]).app
    return TestClient(app)


def test_x_api_key_auth_works_against_supabase_store(monkeypatch) -> None:
    """200 con la clave valida, 401 con una invalida - nunca 500."""
    client = _client(monkeypatch)

    ok = client.get("/api/v1/investigations/history", headers={"X-API-Key": _LIVE})
    assert ok.status_code == 200, ok.text
    assert ok.json() == []

    bad = client.get("/api/v1/investigations/history", headers={"X-API-Key": "hd_wrong"})
    assert bad.status_code == 401, bad.text


def test_mcp_service_key_check_reads_the_same_store(monkeypatch) -> None:
    """El middleware MCP (server.py) llama al mismo verify_api_key: la clave
    valida pasa y la invalida se rechaza, sin AttributeError."""
    from app.mcp.server import _valid_service_key

    _client(monkeypatch)
    assert _valid_service_key(_LIVE) is True
    assert _valid_service_key("hd_wrong") is False


def test_build_store_follows_supabase_config(monkeypatch, tmp_path) -> None:
    """La factory es la unica seleccion de store: auth, cuota y CLI."""
    from app.core.config import Settings
    from app.infrastructure import factory

    monkeypatch.setattr(
        factory,
        "get_settings",
        lambda: Settings(
            supabase_url="https://project.supabase.co",
            supabase_service_role_key="service-role",
            supabase_secret_key=None,
            database_path=str(tmp_path / "unused.db"),
        ),
    )
    assert isinstance(factory.build_store(), SupabaseStore)

    monkeypatch.setattr(
        factory,
        "get_settings",
        lambda: Settings(
            supabase_url=None,
            supabase_service_role_key=None,
            supabase_secret_key=None,
            database_path=str(tmp_path / "local.db"),
        ),
    )
    from app.infrastructure.store import SqliteStore

    assert isinstance(factory.build_store(), SqliteStore)


def test_cli_keys_are_created_in_the_store_that_verifies_them(monkeypatch, tmp_path) -> None:
    """Si el API verifica en Supabase, el CLI debe crear en Supabase: una
    clave creada en SQLite y verificada en Supabase es invalida en
    silencio (401 eterno)."""
    from app.core.config import Settings
    from app.cli import _store
    from app.infrastructure import factory

    monkeypatch.setattr(
        factory,
        "get_settings",
        lambda: Settings(
            supabase_url="https://project.supabase.co",
            supabase_service_role_key="service-role",
            supabase_secret_key=None,
            database_path=str(tmp_path / "unused.db"),
        ),
    )
    assert isinstance(_store(), SupabaseStore)
