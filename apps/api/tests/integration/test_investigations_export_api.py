from fastapi.testclient import TestClient

from app.agents.mcp.mock_server import MockMcpClient
from app.main import app
from app.services.orchestrator import InvestigationOrchestrator, get_orchestrator


def _hermetic_client() -> TestClient:
    clients = {
        provider_name: MockMcpClient(provider_name)
        for provider_name in (
            "mcp-virustotal",
            "mcp-shodan",
            "mcp-abuseipdb",
            "mcp-rdap",
            "mcp-otx",
            "mcp-greynoise",
            "mcp-misp",
            "mcp-opencti",
        )
    }
    app.dependency_overrides[get_orchestrator] = lambda: InvestigationOrchestrator(clients=clients)
    return TestClient(app)


def test_export_txt_returns_tactical_report() -> None:
    client = _hermetic_client()
    try:
        response = client.get("/api/v1/investigations/export", params={"ioc": "8.8.8.8"})
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "attachment" in response.headers["content-disposition"]
    body = response.text
    assert "HUNTDECK / IOC REPORT" in body
    assert "NORMALIZED: 8.8.8.8" in body
    assert "TYPE: ipv4" in body
    assert "RISK:" in body


def test_export_csv_returns_field_value_rows() -> None:
    client = _hermetic_client()
    try:
        response = client.get(
            "/api/v1/investigations/export", params={"ioc": "8.8.8.8", "format": "csv"}
        )
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]
    assert response.headers["content-disposition"].endswith('.csv"')
    lines = response.text.splitlines()
    assert lines[0] == "field,value"
    assert any(line.startswith("ioc.normalized,") and "8.8.8.8" in line for line in lines)
    assert any(line.startswith("risk.severity,") for line in lines)


def test_export_csv_neutralizes_formula_injection() -> None:
    """CWE-1236 (OWASP CSV Injection): un IOC valido con signo inicial
    debe conservarse literal en el CSV - el prefijo apostrofo impide que
    la hoja de calculo lo evaluable como formula sin perder el dato."""
    client = _hermetic_client()
    try:
        response = client.get(
            "/api/v1/investigations/export",
            params={"ioc": "+1 (415) 555-0101", "format": "csv"},
        )
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert response.status_code == 200
    lines = response.text.splitlines()
    raw = next(line for line in lines if line.startswith("ioc.raw,"))
    normalized = next(line for line in lines if line.startswith("ioc.normalized,"))
    assert raw == "ioc.raw,'+1 (415) 555-0101"
    assert normalized == "ioc.normalized,'+14155550101"
    # Sin prefijo la celda empezaria por +, evaluable en Excel/LibreOffice.
    assert ",+14155550101" not in response.text


def test_csv_safe_prefixes_every_formula_char() -> None:
    from app.api.v1.routes.investigations import _csv_safe

    for payload in (
        "=cmd|'/c calc'!A0",
        "+14155550101",
        "-2+3",
        "@SUM(1+1)",
        "\tx",
        "\rx",
    ):
        assert _csv_safe(payload) == "'" + payload, payload
    # Valores normales y vacios pasan intactos (score/enum no cambian).
    assert _csv_safe("evil.example") == "evil.example"
    assert _csv_safe("85") == "85"
    assert _csv_safe("") == ""


def test_export_rejects_invalid_ioc_without_quota_side_effect() -> None:
    client = _hermetic_client()
    try:
        response = client.get("/api/v1/investigations/export", params={"ioc": "not an ioc"})
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert response.status_code == 422
    assert response.json()["detail"] == "Unsupported or malformed IOC."


def test_export_rejects_unknown_format() -> None:
    client = _hermetic_client()
    try:
        response = client.get(
            "/api/v1/investigations/export", params={"ioc": "8.8.8.8", "format": "pdf"}
        )
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert response.status_code == 422
