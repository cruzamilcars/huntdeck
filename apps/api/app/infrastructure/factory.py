"""Store selection: Supabase (production) vs local SQLite (dev/fallback).

Single source of truth so the auth path (``get_quota_store().verify_api_key``),
the quota service and the ``apikey`` CLI all talk to the SAME store. Keys
created in one store and verified in another are silently invalid, and a
store missing ``verify_api_key`` turned every ``X-API-Key`` request into a
500 (SupabaseStore before #44).

Supabase is selected when ``SUPABASE_URL`` and a service-role key
(``SUPABASE_SERVICE_ROLE_KEY`` or ``SUPABASE_SECRET_KEY``) are set;
otherwise the app falls back to the local SQLite file (no credentials
required). The Supabase import stays lazy so deployments without httpx
and without Supabase never load it.
"""

from app.core.config import get_settings


def build_store():
    from app.infrastructure.store import SqliteStore
    from app.infrastructure.supabase_store import SupabaseStore

    settings = get_settings()
    supabase_key = settings.supabase_service_role_key or settings.supabase_secret_key
    if settings.supabase_url and supabase_key:
        return SupabaseStore(
            url=settings.supabase_url,
            service_role_key=supabase_key,
        )
    return SqliteStore(settings.database_path)


__all__ = ["build_store"]
