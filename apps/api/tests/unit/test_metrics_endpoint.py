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
    # ONE HTTP call total for this file: the suite shares the anon
    # rate-limit bucket (60/min) in a single CI process, and POSTing real
    # investigations would also burn the shared dev-user daily quota that
    # later tests depend on. Direct increments + a single scrape prove
    # both the wiring and the exposition format.
    metrics.inc_investigation("single")
    response = TestClient(app).get("/api/v1/system/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "huntdeck_investigations_total" in response.text
    assert 'huntdeck_investigations_total{endpoint="single"} 1' in response.text
