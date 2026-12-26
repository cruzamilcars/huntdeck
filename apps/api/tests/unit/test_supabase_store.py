import json
from datetime import date

import httpx
import pytest

from app.core.security import CurrentUser
from app.domain.ioc.types import IocType, ParsedIoc
from app.infrastructure.supabase_store import SupabaseStore
from app.schemas.investigation import InvestigationResponse, RiskSummary


def response_for(ioc: str) -> InvestigationResponse:
    return InvestigationResponse(
        ioc=ParsedIoc(raw=ioc, normalized=ioc, type=IocType.IPV4),
        risk=RiskSummary(score=42, severity="medium"),
        modules={},
        mappings={},
        sources=["mock"],
        mcp_servers_queried=["mock"],
        used_byok=False,
        quota={"reason": "platform_quota"},
    )


def store_with(handler) -> SupabaseStore:
    transport = httpx.MockTransport(handler)
    return SupabaseStore(
        url="https://project.supabase.co",
        service_role_key="test-service-role",
        transport=transport,
    )


def test_reserve_usage_calls_rpc_and_returns_decision() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/v1/user_api_keys":
            return httpx.Response(200, json=[{"provider": "virustotal"}])
        assert request.url.path == "/rest/v1/rpc/reserve_daily_usage"
        assert request.headers["apikey"] == "test-service-role"
        payload = json.loads(request.read().decode())
        assert payload["p_org_id"] == "o1"
        assert payload["p_usage_date"] == "2026-01-01"
        assert payload["p_byok_providers"] == ["virustotal"]
        return httpx.Response(
            200,
            json=[
                {
                    "allowed": True,
                    "used_byok": True,
                    "free_queries_used": 3,
                    "byok_queries_used": 2,
                    "reason": "byok",
                }
            ],
        )

    store = store_with(handler)
    user = CurrentUser(user_id="u1", org_id="o1")
    decision = store.reserve_usage(user, date(2026, 1, 1), 10, {"virustotal"})

    assert decision == (True, True, 3, 2, "byok")


def test_reserve_usage_exhausted() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[
                {
                    "allowed": False,
                    "used_byok": False,
                    "free_queries_used": 10,
                    "byok_queries_used": 0,
                    "reason": "quota_exhausted",
                }
            ],
        )

    store = store_with(handler)
    user = CurrentUser(user_id="u1", org_id="o1")
    decision = store.reserve_usage(user, date(2026, 1, 1), 10, set())

    assert decision == (False, False, 10, 0, "quota_exhausted")


def test_reserve_usage_filters_byok_providers_to_registered_keys() -> None:
    """CWE-770: solo las claves registradas del usuario viajan al RPC.

    El header X-BYOK-Providers declara ``virustotal,hibp``; el registro
    (user_api_keys) solo tiene ``virustotal``. El RPC debe recibir unico y
    exclusivamente la interseccion - ``hibp`` sin clave no desbloquea nada.
    """
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/v1/user_api_keys":
            seen["registry"] = dict(request.url.params)
            return httpx.Response(200, json=[{"provider": "virustotal"}])
        payload = json.loads(request.read().decode())
        seen["rpc"] = payload
        return httpx.Response(
            200,
            json=[
                {
                    "allowed": True,
                    "used_byok": True,
                    "free_queries_used": 10,
                    "byok_queries_used": 1,
                    "reason": "byok",
                }
            ],
        )

    store = store_with(handler)
    user = CurrentUser(user_id="u1", org_id="o1")
    decision = store.reserve_usage(user, date(2026, 1, 1), 10, {"virustotal", "hibp"})

    assert seen["registry"]["user_id"] == "eq.u1"
    assert seen["registry"]["enabled"] == "eq.true"
    assert seen["rpc"]["p_byok_providers"] == ["virustotal"]
    assert decision == (True, True, 10, 1, "byok")


def test_reserve_usage_fails_closed_when_key_registry_unreachable() -> None:
    """Sin registro accesible no hay BYOK: cuota cerrada, nunca abierta."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/v1/user_api_keys":
            return httpx.Response(404, json={"message": "relation does not exist"})
        payload = json.loads(request.read().decode())
        assert payload["p_byok_providers"] == []
        return httpx.Response(
            200,
            json=[
                {
                    "allowed": False,
                    "used_byok": False,
                    "free_queries_used": 10,
                    "byok_queries_used": 0,
                    "reason": "quota_exhausted",
                }
            ],
        )

    store = store_with(handler)
    user = CurrentUser(user_id="u1", org_id="o1")
    decision = store.reserve_usage(user, date(2026, 1, 1), 10, {"virustotal"})

    assert decision == (False, False, 10, 0, "quota_exhausted")


def test_save_investigation_posts_row() -> None:
    seen: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.read())
        return httpx.Response(201, json=[{}])

    store = store_with(handler)
    store.save_investigation(
        CurrentUser(user_id="u1", org_id="o1"),
        response_for("8.8.8.8"),
    )

    payload = json.loads(seen[0].decode())
    assert payload["raw_ioc"] == "8.8.8.8"
    assert payload["ioc_type"] == "ipv4"
    assert payload["org_id"] == "o1"
    assert "result_json" in payload


def test_list_investigations_queries_scoped_and_flattens_sources() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/rest/v1/investigations"
        params = request.url.params
        assert params["org_id"] == "eq.o1"
        assert params["user_id"] == "eq.u1"
        assert params["order"] == "created_at.desc"
        assert params["limit"] == "5"
        assert "sources" in params["select"]
        return httpx.Response(
            200,
            json=[
                {
                    "raw_ioc": "1.1.1.1",
                    "normalized_ioc": "1.1.1.1",
                    "ioc_type": "ipv4",
                    "risk_score": 54,
                    "severity": "medium",
                    "sources": ["mcp-virustotal"],
                    "used_byok": False,
                    "created_at": "2026-08-10T23:50:45+00:00",
                }
            ],
        )

    store = store_with(handler)
    rows = store.list_investigations(CurrentUser(user_id="u1", org_id="o1"), limit=5)

    assert rows[0]["normalized_ioc"] == "1.1.1.1"
    assert rows[0]["sources"] == '["mcp-virustotal"]'


def test_supabase_errors_raise_http_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "Invalid API key"})

    store = store_with(handler)
    user = CurrentUser(user_id="u1", org_id="o1")

    with pytest.raises(httpx.HTTPStatusError):
        store.reserve_usage(user, date(2026, 1, 1), 10, set())


# --- service API keys --------------------------------------------------------


def test_verify_api_key_returns_org_and_touches_last_used() -> None:
    """Paridad con SqliteStore.verify_api_key: org desde el binding,
    caducidad filtrada SERVER-SIDE y last_used_at actualizado."""
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            seen["get"] = dict(request.url.params)
            return httpx.Response(200, json=[{"org_id": "o1"}])
        seen["patch"] = (dict(request.url.params), json.loads(request.read().decode()))
        return httpx.Response(204)

    store = store_with(handler)
    assert store.verify_api_key("deadbeef") == "o1"

    assert seen["get"]["key_hash"] == "eq.deadbeef"
    assert seen["get"]["enabled"] == "eq.true"
    # Expirar en el servidor: una clave vencida ni siquiera se devuelve.
    assert seen["get"]["or"].startswith("(expires_at.is.null,expires_at.gt.")
    assert seen["patch"][0]["key_hash"] == "eq.deadbeef"
    assert "last_used_at" in seen["patch"][1]


def test_verify_api_key_fails_closed_missing_disabled_or_unreachable() -> None:
    """None en los 4 casos: inexistente, deshabilitada, PostgREST caido o
    migracion 013 sin aplicar (404). Nunca excepcion: por la via de
    autenticacion eso es un 500, no un 401."""

    def missing(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[])

    def unreachable(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"code": "42P01", "message": "relation does not exist"})

    assert store_with(missing).verify_api_key("nope") is None
    assert store_with(unreachable).verify_api_key("nope") is None


def test_api_key_crud_over_postgrest() -> None:
    posts: list[dict] = []
    gets: list[dict] = []
    patches: list[tuple[dict, dict]] = []
    state = {"enabled": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            payload = json.loads(request.read().decode())
            posts.append(payload)
            return httpx.Response(201, json=[{"id": 7, **payload}])
        if request.method == "PATCH":
            payload = json.loads(request.read().decode())
            patches.append((dict(request.url.params), payload))
            # PostgREST aplica el filtro: solo devuelve fila si la clave
            # sigue habilitada (asi la segunda revocacion no afecta filas).
            if request.url.params.get("enabled") == "eq.true" and state["enabled"]:
                state["enabled"] = False
                return httpx.Response(200, json=[{"id": 7}])
            return httpx.Response(200, json=[])
        gets.append(dict(request.url.params))
        return httpx.Response(
            200,
            json=[
                {
                    "id": 7,
                    "name": "ci-bot",
                    "org_id": "o1",
                    "created_at": "2026-12-26T00:00:00+00:00",
                    "last_used_at": None,
                    "enabled": True,
                    "expires_at": None,
                }
            ],
        )

    store = store_with(handler)
    assert store.create_api_key("ci-bot", "o1", "hash", expires_at=None) == 7
    rows = store.list_api_keys()
    assert rows[0]["name"] == "ci-bot" and rows[0]["enabled"] is True
    assert store.revoke_api_key(7) is True
    assert store.revoke_api_key(7) is False  # ya revocada: sin filas afectadas

    assert posts[0] == {"name": "ci-bot", "key_hash": "hash", "org_id": "o1"}
    assert "expires_at" not in posts[0]  # None no viaja: default de la tabla
    assert gets[0]["order"] == "created_at.desc"
    assert "expires_at" in gets[0]["select"] and "last_used_at" in gets[0]["select"]
    # Filtro enabled=eq.true + Prefer return=representation: solo la primera
    # revocacion afecta filas.
    assert patches[0][0] == {"id": "eq.7", "enabled": "eq.true"}
    assert patches[0][1] == {"enabled": False}
    assert patches[1][0] == {"id": "eq.7", "enabled": "eq.true"}
