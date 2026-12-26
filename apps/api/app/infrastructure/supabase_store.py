"""Supabase (PostgREST + service-role) store.

Drop-in replacement for :class:`~app.infrastructure.store.SqliteStore`
implementing the same three-method interface, so the quota service and the
investigations route work unchanged against a live Supabase project.

Selected by the factory when SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are
set; otherwise the app falls back to the local SQLite store (no credentials
required). Quota reservation is delegated to the atomic SQL function
``public.reserve_daily_usage`` (supabase/migrations/002_quota_reserve_rpc.sql)
which rows locks the daily_usage row, so concurrent requests cannot
double-spend the free quota.

Note: org/user identifiers must be legal UUIDs when talking to Supabase
(the local dev-mode fallback uses free-form strings like "dev-org").
"""

import json
from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx

from app.core.security import CurrentUser
from app.domain.ioc.types import ParsedIoc
from app.schemas.investigation import InvestigationResponse

HISTORY_SELECT = ",".join(
    [
        "raw_ioc",
        "normalized_ioc",
        "ioc_type",
        "risk_score",
        "severity",
        "sources",
        "used_byok",
        "created_at",
    ]
)


TRENDING_SELECT = ",".join(
    [
        "normalized_ioc",
        "ioc_type",
        "risk_score",
        "severity",
        "created_at",
        "result_json",
    ]
)


class SupabaseStore:
    def __init__(
        self,
        *,
        url: str,
        service_role_key: str,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base = url.rstrip("/") + "/rest/v1"
        self._client = httpx.Client(
            base_url=self._base,
            headers={
                "apikey": service_role_key,
                "Authorization": f"Bearer {service_role_key}",
                "Content-Type": "application/json",
            },
            timeout=timeout,
            transport=transport,
        )

    def prune_investigations(self, retention_days: int) -> int:
        """Delete investigations older than ``retention_days`` days via PostgREST.

        Returns the number of rows removed (from the Content-Range header).
        ``retention_days <= 0`` disables retention (no-op).
        """
        if retention_days <= 0:
            return 0
        cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).isoformat()
        response = self._client.delete(
            "/investigations",
            params={"created_at": f"lt.{cutoff}"},
            headers={"Prefer": "return=representation"},
        )
        response.raise_for_status()
        return len(response.json())

    def close(self) -> None:
        self._client.close()

    # --- quota ---------------------------------------------------------------

    def reserve_usage(
        self,
        user: CurrentUser,
        usage_date: date,
        daily_free_quota: int,
        byok_providers: set[str],
    ) -> tuple[bool, bool, int, int, str]:
        # El header X-BYOK-Providers lo declara el cliente: sin validarlo
        # contra user_api_keys, agotada la cuota cualquier string del
        # header seguia desbloqueando investigaciones ilimitadas sobre
        # las claves de la plataforma (CWE-770). Solo las claves
        # declaradas Y registradas viajan al RPC; vacio = sin BYOK.
        if byok_providers:
            byok_providers = byok_providers & self.list_byok_providers(user)
        payload = {
            "p_org_id": user.org_id,
            "p_user_id": user.user_id,
            "p_usage_date": usage_date.isoformat(),
            "p_daily_free_quota": daily_free_quota,
            "p_byok_providers": sorted(byok_providers),
        }
        response = self._client.post("/rpc/reserve_daily_usage", json=payload)
        response.raise_for_status()
        rows: list[dict[str, Any]] = response.json()
        if not rows:
            raise RuntimeError("reserve_daily_usage returned no rows")
        row = rows[0]
        return (
            bool(row["allowed"]),
            bool(row["used_byok"]),
            int(row["free_queries_used"]),
            int(row["byok_queries_used"]),
            str(row["reason"]),
        )

    def list_byok_providers(self, user: CurrentUser) -> set[str]:
        """Proveedores con una clave BYOK activa registrada por el usuario.

        Es la validacion del header ``X-BYOK-Providers``: sin comprobar el
        registro, cualquier caller agotada su cuota diaria declaraba
        cualquier string en el header y seguia investigando sin techo con
        las claves de la plataforma (CWE-770). Solo cuentan claves vigentes
        (``enabled``, sin ``revoked_at``, sin expirar) del propio usuario.

        Fail closed: si el registro no responde, el conjunto queda vacio y
        la cuota sigue cerrada - preferible un 402 honesto antes que abrir
        el techo por una consulta caida.
        """
        params = {
            "select": "provider",
            "user_id": f"eq.{user.user_id}",
            "enabled": "eq.true",
            "revoked_at": "is.null",
            "or": f"(expires_at.is.null,expires_at.gt.{datetime.now(UTC).isoformat()})",
        }
        try:
            response = self._client.get("/user_api_keys", params=params)
            response.raise_for_status()
        except (httpx.HTTPStatusError, httpx.RequestError):
            return set()
        return {str(row["provider"]) for row in response.json() if row.get("provider")}

    # --- service API keys ----------------------------------------------------
    #
    # Espejo de SqliteStore.create/list/revoke/verify_api_key sobre la tabla
    # public.service_api_keys (supabase/migrations/013_service_api_keys.sql).
    # Sin estos metodos, con SUPABASE_URL activo, get_quota_store() devolvia
    # un SupabaseStore sin verify_api_key y CADA request con X-API-Key (REST)
    # o Bearer de servicio (MCP) explotaba en AttributeError -> 500: la
    # autenticacion de servicio estaba rota en el unico modo de produccion.

    def create_api_key(
        self, name: str, org_id: str, key_hash: str, expires_at: str | None = None
    ) -> int:
        row: dict[str, Any] = {"name": name, "key_hash": key_hash, "org_id": org_id}
        if expires_at:
            row["expires_at"] = expires_at
        response = self._client.post(
            "/service_api_keys",
            json=row,
            headers={"Prefer": "return=representation"},
        )
        response.raise_for_status()
        return int(response.json()[0]["id"])

    def list_api_keys(self) -> list[dict]:
        response = self._client.get(
            "/service_api_keys",
            params={
                "select": "id,name,org_id,created_at,last_used_at,enabled,expires_at",
                "order": "created_at.desc",
            },
        )
        response.raise_for_status()
        return response.json()

    def revoke_api_key(self, key_id: int) -> bool:
        # enabled=eq.true en el filtro: revocar dos veces no cuenta como
        # exito (paridad con el rowcount de SQLite).
        response = self._client.patch(
            "/service_api_keys",
            params={"id": f"eq.{key_id}", "enabled": "eq.true"},
            json={"enabled": False},
            headers={"Prefer": "return=representation"},
        )
        response.raise_for_status()
        return len(response.json()) > 0

    def verify_api_key(self, key_hash: str) -> str | None:
        """Return the org_id bound to the key, or None when invalid/expired.

        Fail closed igual que SqliteStore: habilitada + sin expirar, con el
        filtro de caducidad corriendo SERVER-SIDE (mismo patron or=(is.null,
        gt.now) que list_byok_providers) en vez de parsear timestamps en el
        cliente. Un store inaccesible (PostgREST caido, migracion 013 sin
        aplicar) devuelve None: 401 honesto, nunca un 500 por la via de
        autenticacion.
        """
        params = {
            "select": "org_id",
            "key_hash": f"eq.{key_hash}",
            "enabled": "eq.true",
            "or": f"(expires_at.is.null,expires_at.gt.{datetime.now(UTC).isoformat()})",
        }
        try:
            response = self._client.get("/service_api_keys", params=params)
            response.raise_for_status()
        except (httpx.HTTPStatusError, httpx.RequestError):
            return None
        rows = response.json()
        if not rows:
            return None
        # last_used_at es telemetria: si el PATCH falla, la autenticacion
        # no se cae por ello.
        try:
            self._client.patch(
                "/service_api_keys",
                params={"key_hash": f"eq.{key_hash}"},
                json={"last_used_at": datetime.now(UTC).isoformat()},
                headers={"Prefer": "return=minimal"},
            )
        except (httpx.HTTPStatusError, httpx.RequestError):
            pass
        return str(rows[0]["org_id"])

    # --- investigations ------------------------------------------------------

    def save_investigation(self, user: CurrentUser, result: InvestigationResponse) -> None:
        row = {
            "org_id": user.org_id,
            "user_id": user.user_id,
            "raw_ioc": result.ioc.raw,
            "normalized_ioc": result.ioc.normalized,
            "ioc_type": str(result.ioc.type),
            "risk_score": result.risk.score,
            "severity": result.risk.severity,
            "sources": result.sources,
            "mcp_servers_queried": result.mcp_servers_queried,
            "used_byok": result.used_byok,
            "result_json": json.loads(result.model_dump_json()),
        }
        response = self._client.post("/investigations", json=row)
        response.raise_for_status()

    def list_investigations(
        self,
        user: CurrentUser,
        limit: int = 50,
        offset: int = 0,
        query: str | None = None,
        severity: str | None = None,
    ) -> list[dict[str, Any]]:
        params: dict[str, str] = {
            "select": HISTORY_SELECT,
            "org_id": f"eq.{user.org_id}",
            "user_id": f"eq.{user.user_id}",
            "order": "created_at.desc",
            "limit": str(limit),
            "offset": str(offset),
        }
        if query:
            # PostgREST ilike con '*' de wildcard; neutralizar comodines
            # del usuario para que busque texto literal case-insensitive.
            needle = query.replace("%", "").replace("_", "").replace("*", "").replace(",", "")
            if needle:
                params["normalized_ioc"] = f"ilike.*{needle}*"
        if severity:
            params["severity"] = f"eq.{severity}"
        response = self._client.get("/investigations", params=params)
        response.raise_for_status()
        rows: list[dict[str, Any]] = response.json()

        def _flatten(row: dict[str, Any]) -> dict[str, Any]:
            flat = dict(row)
            flat["sources"] = json.dumps(row.get("sources") or [])
            return flat

        return [_flatten(row) for row in rows]

    def count_investigations(
        self,
        user: CurrentUser,
        query: str | None = None,
        severity: str | None = None,
    ) -> int:
        """COUNT via PostgREST Prefer: count=exact (Content-Range total)."""
        params: dict[str, str] = {
            "select": "normalized_ioc",
            "org_id": f"eq.{user.org_id}",
            "user_id": f"eq.{user.user_id}",
            "limit": "1",
            "offset": "0",
        }
        if query:
            needle = query.replace("%", "").replace("_", "").replace("*", "").replace(",", "")
            if needle:
                params["normalized_ioc"] = f"ilike.*{needle}*"
        if severity:
            params["severity"] = f"eq.{severity}"
        response = self._client.get(
            "/investigations", params=params, headers={"Prefer": "count=exact"}
        )
        response.raise_for_status()
        content_range = response.headers.get("content-range", "")
        try:
            return int(content_range.rsplit("/", 1)[-1])
        except (ValueError, IndexError):
            return len(response.json())

    def recent_investigations(
        self, user: CurrentUser, since_iso: str, limit: int = 2000
    ) -> list[dict[str, Any]]:
        """Windowed investigation rows for trend aggregation (PostgREST).

        Mirrors :meth:`SqliteStore.recent_investigations`; ``result_json``
        arrives decoded (jsonb) instead of as a string — both shapes are
        accepted by :func:`app.services.trending.build_trending`.
        """
        params: dict[str, str] = {
            "select": TRENDING_SELECT,
            "org_id": f"eq.{user.org_id}",
            "user_id": f"eq.{user.user_id}",
            "created_at": f"gte.{since_iso}",
            "order": "created_at.desc",
            "limit": str(limit),
        }
        response = self._client.get("/investigations", params=params)
        response.raise_for_status()
        return response.json()

    def history_for_ioc(
        self, user: CurrentUser, normalized_ioc: str, limit: int = 20
    ) -> list[dict[str, Any]]:
        """Newest-first verdict rows for one normalized IOC (timeline view)."""
        params: dict[str, str] = {
            "select": "normalized_ioc,ioc_type,risk_score,severity,created_at",
            "org_id": f"eq.{user.org_id}",
            "user_id": f"eq.{user.user_id}",
            "normalized_ioc": f"eq.{normalized_ioc}",
            "order": "created_at.desc",
            "limit": str(limit),
        }
        response = self._client.get("/investigations", params=params)
        response.raise_for_status()
        return response.json()

    def stats(self, user: CurrentUser, days: int = 14) -> dict[str, Any]:
        """Aggregate metrics over the user's investigations.

        PostgREST has no GROUP BY aggregation for arbitrary expressions, so we
        fetch the scoped rows and aggregate in Python. Fine for analytics
        volumes; move to a SQL view if it ever becomes hot.
        """
        rows = self.list_investigations(user, limit=1000)
        by_severity: dict[str, int] = {}
        by_type: dict[str, int] = {}
        by_day: dict[str, int] = {}
        ioc_counts: dict[str, int] = {}
        source_counts: dict[str, int] = {}
        scores: list[int] = []
        byok_count = 0

        for row in rows:
            severity = str(row.get("severity") or "unknown")
            by_severity[severity] = by_severity.get(severity, 0) + 1
            ioc_type = str(row.get("ioc_type") or "unknown")
            by_type[ioc_type] = by_type.get(ioc_type, 0) + 1
            day = str(row.get("created_at") or "")[:10]
            if day:
                by_day[day] = by_day.get(day, 0) + 1
            ioc = str(row.get("normalized_ioc") or "unknown")
            ioc_counts[ioc] = ioc_counts.get(ioc, 0) + 1
            for source in json.loads(row.get("sources") or "[]"):
                source_counts[str(source)] = source_counts.get(str(source), 0) + 1
            score = row.get("risk_score")
            if isinstance(score, (int, float)):
                scores.append(int(score))
            if row.get("used_byok"):
                byok_count += 1

        daily_dates = sorted(by_day.keys())[-days:]
        return {
            "total": len(rows),
            "avg_risk_score": round(sum(scores) / len(scores), 1) if scores else None,
            "byok_count": byok_count,
            "by_severity": by_severity,
            "by_type": by_type,
            "top_iocs": [
                {"ioc": ioc, "count": count}
                for ioc, count in sorted(
                    ioc_counts.items(), key=lambda item: item[1], reverse=True
                )[:5]
            ],
            "daily": [{"date": day, "count": by_day[day]} for day in daily_dates],
            "sources_used": [
                {"source": source, "count": count}
                for source, count in sorted(
                    source_counts.items(), key=lambda item: item[1], reverse=True
                )
            ],
        }

    # --- watchlist -----------------------------------------------------------

    def add_watch_item(
        self,
        user: CurrentUser,
        parsed_ioc: ParsedIoc,
        note: str | None = None,
    ) -> dict:
        row = {
            "org_id": user.org_id,
            "user_id": user.user_id,
            "raw_ioc": parsed_ioc.raw,
            "normalized_ioc": parsed_ioc.normalized,
            "ioc_type": str(parsed_ioc.type),
            "note": note or None,
        }
        response = self._client.post(
            "/watchlist",
            params={"on_conflict": "org_id,user_id,normalized_ioc"},
            headers={"Prefer": "resolution=merge-duplicates,return=representation"},
            json=row,
        )
        response.raise_for_status()
        created = response.json()
        if isinstance(created, list) and created:
            return created[0]
        raise RuntimeError("Supabase did not return the created watchlist row")

    def list_watch_items(self, user: CurrentUser) -> list[dict]:
        params: dict[str, str] = {
            "org_id": f"eq.{user.org_id}",
            "user_id": f"eq.{user.user_id}",
            "order": "created_at.desc",
        }
        response = self._client.get("/watchlist", params=params)
        response.raise_for_status()
        return response.json()

    def remove_watch_item(self, user: CurrentUser, normalized_ioc: str) -> bool:
        response = self._client.delete(
            "/watchlist",
            params={
                "normalized_ioc": f"eq.{normalized_ioc}",
                "org_id": f"eq.{user.org_id}",
                "user_id": f"eq.{user.user_id}",
            },
            headers={"Prefer": "count=exact"},
        )
        response.raise_for_status()
        content_range = response.headers.get("content-range", "")
        if "/" in content_range:
            total = content_range.split("/")[-1]
            if total != "*":
                return int(total) > 0
        if response.text.strip():
            try:
                return len(response.json()) > 0
            except (ValueError, TypeError):
                pass
        return True

    def touch_watch_item(
        self,
        user: CurrentUser,
        normalized_ioc: str,
        risk_score: int | None,
        severity: str | None,
    ) -> None:
        from datetime import UTC, datetime

        # Verdict-drift tracking: read the previous check, flag the change
        # (same semantics as SqliteStore.touch_watch_item).
        current = self._client.get(
            "/watchlist",
            params={
                "normalized_ioc": f"eq.{normalized_ioc}",
                "org_id": f"eq.{user.org_id}",
                "user_id": f"eq.{user.user_id}",
                "select": "last_risk_score,last_severity",
            },
        )
        current.raise_for_status()
        rows = current.json()
        old_score = rows[0].get("last_risk_score") if rows else None
        old_severity = rows[0].get("last_severity") if rows else None
        changed = old_severity is not None and (severity != old_severity or risk_score != old_score)
        now = datetime.now(UTC).isoformat()
        payload: dict[str, str | int | None] = {
            "last_checked_at": now,
            "last_risk_score": risk_score,
            "last_severity": severity,
        }
        if changed:
            payload.update(
                {
                    "previous_severity": old_severity,
                    "previous_score": old_score,
                    "changed_at": now,
                }
            )
        else:
            payload.update({"previous_severity": None, "previous_score": None, "changed_at": None})
        response = self._client.patch(
            "/watchlist",
            params={
                "normalized_ioc": f"eq.{normalized_ioc}",
                "org_id": f"eq.{user.org_id}",
                "user_id": f"eq.{user.user_id}",
            },
            json=payload,
        )
        response.raise_for_status()


__all__ = ["SupabaseStore"]
