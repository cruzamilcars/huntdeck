"""FIRST.org EPSS adapter (no API key required).

EPSS (Exploit Prediction Scoring System) is the daily probability that a
CVE will be exploited in the wild in the next 30 days, modeled by FIRST
over real exploitation evidence. Together with CISA KEV it is the
standard 2025-2026 triage pair: KEV says "this one IS exploited right
now", EPSS ranks "how likely the next ones are" so a queue of 50 CVEs
can be ordered by real risk instead of CVSS alone. The public API needs
no key; the score changes at most daily, so responses are cached per CVE
for an hour.

An EPSS score is a probability, not a verdict of malice: the observation
carries the score and a band tag, and the orchestrator derives severity
from it. A missing row (usually a brand-new CVE) is reported honestly as
score 0 for THIS signal with an explicit `epss:no-data` tag, never as a
claim that the vulnerability is safe.
"""

import time

import httpx

from app.domain.ioc.types import IocType, ParsedIoc
from app.schemas.investigation import McpObservation

BASE_URL = "https://api.first.org"
EPSS_PATH = "/data/v1/epss"
TTL_SECONDS = 3600.0


class FirstEpssMcpClient:
    """Real EPSS adapter implementing the McpClient contract.

    Always available (no API key). Only CVE IOCs are supported; other
    types return a structured "unsupported" observation. Network failures
    become a structured error observation, never an exception.
    """

    name = "mcp-first-epss"

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client or httpx.AsyncClient(timeout=15.0, base_url=BASE_URL)
        # CVE -> (monotonic fetch time, entry | None). entry None means the
        # API answered but has no row for this CVE yet.
        self._cache: dict[str, tuple[float, dict | None]] = {}
        self._ttl = TTL_SECONDS

    async def query(self, ioc: ParsedIoc) -> McpObservation:
        if ioc.type != IocType.CVE:
            return self._error_observation("first_epss_unsupported_ioc")
        state, entry = await self._load(ioc.normalized)
        if state == "unreachable":
            return self._error_observation("first_epss_unreachable")
        if entry is None:
            return self._no_data_observation(ioc, stale=state == "stale")
        return self._scored_observation(ioc, entry, stale=state == "stale")

    async def _load(self, cve: str) -> tuple[str, dict | None]:
        """Return ("ok" | "stale" | "unreachable", entry | None).

        A failed refresh falls back to the cached score (a stale EPSS
        still ranks the queue; the score only moves daily); a first-fetch
        failure reports "unreachable" instead of silently answering
        "score 0", which would read as "not worth patching".
        """
        now = time.monotonic()
        hit = self._cache.get(cve)
        if hit is not None and now - hit[0] < self._ttl:
            return ("ok", hit[1])
        try:
            response = await self._client.get(EPSS_PATH, params={"cve": cve})
            response.raise_for_status()
            data = response.json()
        except (httpx.HTTPStatusError, httpx.RequestError, ValueError):
            if hit is not None:
                return ("stale", hit[1])
            return ("unreachable", None)
        rows = data.get("data") if isinstance(data, dict) else None
        if not isinstance(rows, list):
            if hit is not None:
                return ("stale", hit[1])
            return ("unreachable", None)
        entry = next(
            (row for row in rows if isinstance(row, dict) and row.get("cve") == cve),
            None,
        )
        self._cache[cve] = (now, entry)
        return ("ok", entry)

    def _scored_observation(self, ioc: ParsedIoc, entry: dict, *, stale: bool) -> McpObservation:
        try:
            epss = float(str(entry.get("epss", "")))
        except ValueError:
            # Malformed probability: structured error, never a made-up score.
            return self._error_observation("first_epss_malformed")
        # EPSS is already a 0-1 probability; the huntdeck score is 0-100,
        # so the orchestrator's severity bands (>=85 critical, >=70 high,
        # >=40 medium) map directly onto exploitation likelihood.
        score = round(epss * 100)
        if epss >= 0.5:
            band = "epss:exploitation-likely"
        elif epss >= 0.1:
            band = "epss:exploitation-possible"
        elif epss > 0:
            band = "epss:exploitation-unlikely"
        else:
            band = "epss:score-zero"
        tags = [band]
        if stale:
            tags.append("epss:stale-cache")
        return McpObservation(
            source=self.name,
            raw={
                "entity": ioc.normalized,
                "entity_type": ioc.type,
                "mock": False,
                "epss": entry.get("epss"),
                "percentile": entry.get("percentile"),
                "date": entry.get("date"),
            },
            reputation={"score": score, "tags": tags},
        )

    def _no_data_observation(self, ioc: ParsedIoc, *, stale: bool) -> McpObservation:
        tags = ["epss:no-data"]
        if stale:
            tags.append("epss:stale-cache")
        return McpObservation(
            source=self.name,
            raw={
                "entity": ioc.normalized,
                "entity_type": ioc.type,
                "mock": False,
                "epss": None,
            },
            reputation={"score": 0, "tags": tags},
        )

    def _error_observation(self, reason: str) -> McpObservation:
        return McpObservation(source=self.name, raw={"error": reason, "mock": False})
