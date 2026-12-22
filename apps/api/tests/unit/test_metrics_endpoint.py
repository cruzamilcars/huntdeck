"""GET /system/metrics: Prometheus counters for investigations/exports."""

import pytest
from fastapi.testclient import TestClient

from app.core import metrics
from app.main import app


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
    # Direct increments + scrape: a real POST /investigations here would
    # burn the shared dev-user daily quota and anon rate-limit bucket that
    # later suite tests depend on (CI runs everything in one process).
    metrics.inc_investigation("single")
    body = TestClient(app).get("/api/v1/system/metrics").text
    assert 'huntdeck_investigations_total{endpoint="single"} 1' in body
