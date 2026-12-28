"""Auth gate del endpoint /mcp (Streamable HTTP).

El McpAuthMiddleware era fail-open: sin SUPABASE_JWT_SECRET dejaba /mcp
abierto mientras la REST (mismo settings) ya era fail-closed desde #20/#32
(503 sin ALLOW_DEV_AUTH explicito). Y el tool investigate corre el
orchestrator DIRECTO, sin la cuota gratuita de la REST: un /mcp abierto era
fan-out OSINT ilimitado, no autenticado y sin techo (CWE-306).

Estos tests montan la app CON el middleware (los de test_mcp_server.py
montan sin el, cubren el wire format, no el auth) y controlan el settings
via monkeypatch de get_settings en el modulo del middleware.
"""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.agents.mcp.mock_server import MockMcpClient
from app.core.config import Settings
from app.mcp.server import McpAuthMiddleware, create_mcp_server, mount_mcp
from app.services.orchestrator import InvestigationOrchestrator

_JSON = {"Accept": "application/json"}
# El mounted app de fastmcp exige su lifespan corriendo (session manager):
# el TestClient se consume SIEMPRE como context manager (starlette >= 0.29).

_INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}


def _mock_orchestrator() -> InvestigationOrchestrator:
    clients = {
        name: MockMcpClient(name)
        for name in ("mcp-virustotal", "mcp-shodan", "mcp-abuseipdb", "mcp-hibp")
    }
    return InvestigationOrchestrator(clients=clients)


def _settings(**overrides) -> Settings:
    defaults = {"supabase_jwt_secret": None, "allow_dev_auth": False}
    defaults.update(overrides)
    return Settings(**defaults)


def _client(monkeypatch, settings: Settings):
    monkeypatch.setattr("app.mcp.server.get_settings", lambda: settings)
    mcp_app = create_mcp_server(orchestrator=_mock_orchestrator()).http_app(
        path="/", transport="streamable-http", json_response=True
    )
    app = FastAPI(lifespan=mcp_app.lifespan)
    app.add_middleware(McpAuthMiddleware)
    mount_mcp(app, http_app=mcp_app)
    return TestClient(app)


def _initialize(client: TestClient):
    return client.post("/mcp", headers=_JSON, json=_INIT)


def test_mcp_fail_closed_without_auth_config(monkeypatch) -> None:
    """Sin JWT secret y sin ALLOW_DEV_AUTH: 503, igual que la REST.

    Rojo del bug: el middleware era fail-open y el initialize del MCP
    respondia 200 con la misma configuracion que dejaba la REST en 503.
    """
    with _client(monkeypatch, _settings()) as client:
        response = _initialize(client)
        assert response.status_code == 503, response.text
        assert "ALLOW_DEV_AUTH" in response.text


def test_mcp_open_with_explicit_dev_auth(monkeypatch) -> None:
    """ALLOW_DEV_AUTH=1: abierto, como la REST en modo dev (opt-in explicito)."""
    with _client(monkeypatch, _settings(allow_dev_auth=True)) as client:
        response = _initialize(client)
        assert response.status_code == 200, response.text
        assert response.json()["result"]["serverInfo"]["name"] == "huntdeck"


def test_mcp_requires_valid_service_key_with_jwt_secret(monkeypatch, tmp_path) -> None:
    """Con JWT secret: sin credencial -> 401; con X-API-Key valida -> 200."""
    from app.core.security import hash_api_key
    from app.domain.quota import service as quota_service
    from app.infrastructure.store import SqliteStore

    store = SqliteStore(str(tmp_path / "mcp-keys.db"))
    store.create_api_key("mcp-bot", "o1", hash_api_key("hd_mcp-key"))
    monkeypatch.setattr(quota_service, "_quota_service", object())
    monkeypatch.setattr(quota_service, "_quota_store", store)

    with _client(monkeypatch, _settings(supabase_jwt_secret="secret-for-tests")) as client:
        denied = _initialize(client)
        assert denied.status_code == 401, denied.text

        ok = client.post("/mcp", headers={**_JSON, "X-API-Key": "hd_mcp-key"}, json=_INIT)
        assert ok.status_code == 200, ok.text
        assert ok.json()["result"]["serverInfo"]["name"] == "huntdeck"
