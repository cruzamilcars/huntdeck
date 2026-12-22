"""GET /system/metrics: Prometheus counters for investigations/exports."""

import pytest
from fastapi.testclient import TestClient

from app.agents.mcp.mock_server import MockMcpClient
from app.core import metrics
from app.main import app
from app.services.orchestrator import InvestigationOrchestrator, get_orchestrator


@pytest.fixture(autouse=True)
def _reset():
    metrics.reset_for_tests()
    yield
    metrics.reset_for_tests()


def test_render_prometheus_zero_state() -> None:
    out = metrics.render_prometheus()
    assert "# HELP huntdeck_investigations_total" in out
    assert "# TYPE huntdeck_investigations_total counter" in out
    assert 'huntdeck_investigations_total{endpoint="single"} 0' in out
    assert 'huntdeck_investigations_total{endpoint="bulk"} 0' in out


def test_counters_increment() -> None:
    metrics.inc_investigation("single")
    metrics.inc_investigation("bulk")
    metrics.inc_investigation("bulk")
    metrics.inc_export("stix", 2)
    out = metrics.render_prometheus()
    assert 'huntdeck_investigations_total{endpoint="single"} 1' in out
    assert 'huntdeck_investigations_total{endpoint="bulk"} 2' in out
    assert 'huntdeck_exports_total{format="stix"} 2' in out


def test_metrics_route_serves_prometheus_text() -> None:
    client = TestClient(app)
    response = client.get("/api/v1/system/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "huntdeck_investigations_total" in response.text


def test_investigate_increments_counter() -> None:
    clients = {
        name: MockMcpClient(name)
        for name in ("mcp-virustotal", "mcp-rdap", "mcp-otx", "mcp-opencti", "mcp-misp")
    }
    app.dependency_overrides[get_orchestrator] = lambda: InvestigationOrchestrator(clients=clients)
    try:
        client = TestClient(app)
        assert client.post("/api/v1/investigations", json={"ioc": "8.8.8.8"}).status_code == 200
        body = client.get("/api/v1/system/metrics").text
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)
    assert 'huntdeck_investigations_total{endpoint="single"} 1' in body
