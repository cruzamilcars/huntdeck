"""Unit tests for the STIX 2.1 indicator pattern mapping (stdlib only)."""

from app.api.v1.routes.investigations import _stix_pattern


def test_cve_maps_to_core_vulnerability_sco() -> None:
    assert _stix_pattern("cve", "CVE-2021-44228") == "[vulnerability:name='CVE-2021-44228']"


def test_cve_pattern_escapes_single_quotes() -> None:
    assert _stix_pattern("cve", "CVE-2021-44228'x") == ("[vulnerability:name='CVE-2021-44228\\'x']")


def test_unknown_type_stays_ingestible_as_artifact() -> None:
    # Preserve-content rule (MISP-STIX): never fail the document, fall back
    # to a custom artifact description instead of dropping the indicator.
    assert _stix_pattern("carrier_pigeon", "x") == "[artifact:description='carrier_pigeon:x']"
