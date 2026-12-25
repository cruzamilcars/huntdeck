"""CISA Known Exploited Vulnerabilities (KEV) adapter (no API key required).

The KEV catalog is the authoritative "is this exploited in the wild" signal:
CISA updates it daily with CVEs confirmed under active exploitation, usually
linked to ransomware. Every 2025-2026 triage flow asks this question first -
a CVE in KEV needs patching today, not next sprint. The feed is a public
JSON file (no key, no quota); the catalog is ~1 MB and changes at most
daily, so it is cached in-process for an hour.

Absence from KEV is reported honestly as score 0 for THIS question (not
exploited *yet*), never as a claim that the vulnerability is safe.
"""

import time

import httpx

from app.domain.ioc.types import IocType, ParsedIoc
from app.schemas.investigation import McpObservation

BASE_URL = "https://www.cisa.gov"
KEV_PATH = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CATALOG_TTL_SECONDS = 3600.0


class CisaKevMcpClient:
    """Real KEV adapter implementing the McpClient contract.

    Always available (no API key). Only CVE IOCs are supported; other types
    return a structured "unsupported" observation. Network failures become
    a structured error observation, never an exception.
    """

    name = "mcp-cisa-kev"

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client or httpx.AsyncClient(timeout=15.0, base_url=BASE_URL)
        self._catalog: dict | None = None
        self._catalog_fetched_at = 0.0

    async def query(self, ioc: ParsedIoc) -> McpObservation:
        if ioc.type != IocType.CVE:
            return self._error_observation("cisa_kev_unsupported_ioc")
        catalog = await self._load_catalog()
        if catalog is None:
            return self._error_observation("cisa_kev_unreachable")
        entry = next(
            (
                item
                for item in catalog.get("vulnerabilities", [])
                if isinstance(item, dict) and item.get("cveID") == ioc.normalized
            ),
            None,
        )
        if entry is None:
            return self._not_listed_observation(ioc)
        return self._listed_observation(ioc, entry)

    async def _load_catalog(self) -> dict | None:
        """Fetch the KEV catalog, cached for CATALOG_TTL_SECONDS.

        A failed refresh falls back to the cached copy (a stale KEV beats no
        KEV at all); a first-fetch failure returns None so the caller reports
        "unreachable" instead of silently answering "not listed".
        """
        now = time.monotonic()
        if self._catalog is not None and now - self._catalog_fetched_at < CATALOG_TTL_SECONDS:
            return self._catalog
        try:
            response = await self._client.get(KEV_PATH)
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPStatusError, httpx.RequestError, ValueError):
            return self._catalog
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            return self._catalog
        self._catalog = data
        self._catalog_fetched_at = now
        return data

    def _listed_observation(self, ioc: ParsedIoc, entry: dict) -> McpObservation:
        ransomware = str(entry.get("ransomwareUse", "")).lower() == "known"
        # Known exploited + ransomware = critical; plain KEV = high. Both
        # cross the orchestrator's severity thresholds (>=85 critical, >=70
        # high) without inventing precision the catalog does not carry.
        score = 90 if ransomware else 75
        return McpObservation(
            source=self.name,
            raw={
                "entity": ioc.normalized,
                "entity_type": ioc.type,
                "mock": False,
                "in_kev": True,
                "vulnerabilityName": entry.get("vulnerabilityName"),
                "vendorProject": entry.get("vendorProject"),
                "product": entry.get("product"),
                "dateAdded": entry.get("dateAdded"),
                "dueDate": entry.get("dueDate"),
                "requiredAction": entry.get("requiredAction"),
                "ransomwareUse": entry.get("ransomwareUse"),
            },
            reputation={
                "score": score,
                "verdict": "malicious" if ransomware else "suspicious",
                "tags": [
                    "kev:listed",
                    "kev:ransomware" if ransomware else "kev:no-ransomware",
                ],
            },
        )

    def _not_listed_observation(self, ioc: ParsedIoc) -> McpObservation:
        return McpObservation(
            source=self.name,
            raw={
                "entity": ioc.normalized,
                "entity_type": ioc.type,
                "mock": False,
                "in_kev": False,
            },
            reputation={"score": 0, "verdict": "clean", "tags": ["kev:not-listed"]},
        )

    def _error_observation(self, reason: str) -> McpObservation:
        return McpObservation(source=self.name, raw={"error": reason, "mock": False})
