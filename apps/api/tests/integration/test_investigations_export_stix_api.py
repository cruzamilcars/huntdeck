import json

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


def test_export_bulk_stix_merges_and_dedups() -> None:
    client = _hermetic_client()
    try:
        response = client.post(
            "/api/v1/investigations/export/bulk",
            json={"iocs": ["8.8.8.8", "8.8.8.8", "example.com", "bogus!!"]},
        )
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/stix+json")
    # 1 malformado (bogus!!) reportado; el duplicado no cuenta como error.
    assert response.headers["X-HuntDeck-Export-Errors"] == "1"
    assert response.headers["X-HuntDeck-Export-Succeeded"] == "2"

    bundle = json.loads(response.text)
    assert bundle["type"] == "bundle"
    ids = [obj["id"] for obj in bundle["objects"]]
    assert len(ids) == len(set(ids)), "objetos duplicados en el bundle"
    identities = [o for o in bundle["objects"] if o["type"] == "identity"]
    assert len(identities) == 1
    patterns = {o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"}
    assert "[ipv4-addr:value='8.8.8.8']" in patterns
    assert "[domain-name:value='example.com']" in patterns


def test_export_bulk_stix_all_invalid_422() -> None:
    client = _hermetic_client()
    try:
        response = client.post(
            "/api/v1/investigations/export/bulk",
            json={"iocs": ["bogus!!", ""]},
        )
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)
    # "" viola min_length del schema (422 de validacion) o todo invalido.
    assert response.status_code == 422


def test_export_stix_returns_valid_bundle() -> None:
    client = _hermetic_client()
    try:
        response = client.get(
            "/api/v1/investigations/export", params={"ioc": "8.8.8.8", "format": "stix"}
        )
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/stix+json")
    assert "attachment" in response.headers["content-disposition"]
    assert response.headers["content-disposition"].endswith('.stix"')

    bundle = json.loads(response.text)
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    objects = {
        obj["type"]: obj for obj in bundle["objects"] if obj["type"] in {"identity", "indicator"}
    }
    assert objects["identity"]["name"] == "HuntDeck"
    indicator = objects["indicator"]
    assert indicator["pattern"] == "[ipv4-addr:value='8.8.8.8']"
    assert indicator["pattern_type"] == "stix"
    assert "8.8.8.8" in indicator["description"]

    attack_patterns = [o for o in bundle["objects"] if o["type"] == "attack-pattern"]
    assert attack_patterns
    assert all(
        ref["source_name"] == "mitre-attack"
        for ap in attack_patterns
        for ref in ap["external_references"]
    )
    relationships = [o for o in bundle["objects"] if o["type"] == "relationship"]
    assert relationships
    assert all(r["relationship_type"] == "indicates" for r in relationships)
    assert all(r["source_ref"] == indicator["id"] for r in relationships)


def test_export_stix_domain_uses_domain_pattern() -> None:
    client = _hermetic_client()
    try:
        response = client.get(
            "/api/v1/investigations/export",
            params={"ioc": "evil[.]com", "format": "stix"},
        )
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert response.status_code == 200
    bundle = json.loads(response.text)
    indicator = next(o for o in bundle["objects"] if o["type"] == "indicator")
    # Defanged input is refanged before pattern generation (#11).
    assert indicator["pattern"] == "[domain-name:value='evil.com']"


def test_export_stix_no_deprecated_custom_properties() -> None:
    client = _hermetic_client()
    try:
        response = client.get(
            "/api/v1/investigations/export", params={"ioc": "8.8.8.8", "format": "stix"}
        )
    finally:
        app.dependency_overrides.pop(get_orchestrator, None)

    assert response.status_code == 200
    bundle = json.loads(response.text)
    for obj in bundle["objects"]:
        for key in obj:
            assert not key.startswith("x_misp_"), f"deprecated custom property {key}"
            assert not key.startswith("x-misp-"), f"deprecated custom object {key}"
