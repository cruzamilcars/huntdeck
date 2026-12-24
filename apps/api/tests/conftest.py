import os

import pytest
import httpx

# Test suite runs without a JWT secret: opt in to dev auth BEFORE the app is
# imported (get_settings is lru_cached). Production default stays fail-closed.
os.environ.setdefault("ALLOW_DEV_AUTH", "1")
# Every TestClient request in the suite shares one process-wide bucket
# (default 60/min): near the end of a full run the anonymous bucket
# exhausted and unrelated tests failed with 429. Rate-limit tests build
# their own Settings, so raising the suite default cannot mask them.
os.environ.setdefault("RATE_LIMIT_PER_MINUTE", "10000")
# Same class of problem as the rate limit above: every quota-consuming
# request in the suite (POST investigations, bulk, exports) draws from ONE
# daily quota (default 10) in the shared store, so as those tests
# accumulated the last one hit 402 on a full run - a green CI one unit
# from red. Exhaustion paths are covered with explicit values
# (test_quota.py daily_free_quota=1, bulk 402 fixture, store-level
# asserts), so raising the suite default cannot mask them.
os.environ.setdefault("DAILY_FREE_QUOTA", "1000")

from app.core.config import get_settings  # noqa: E402


def _supabase_dev_org_reset():
    """Reset daily_usage for dev org in Supabase (used by integration tests)."""
    settings = get_settings()
    if not (settings.supabase_url and settings.supabase_secret_key):
        return  # using SQLite, no need to reset
    key = settings.supabase_secret_key
    url = settings.supabase_url.rstrip("/") + "/rest/v1"
    headers = {
        "apikey": key,
        "Authorization": f"Bearer {key}",
        "Prefer": "return=minimal",
    }
    dev_org = "00000000-0000-0000-0000-000000000001"
    dev_user = "00000000-0000-0000-0000-000000000002"
    from datetime import date

    today = date.today().isoformat()

    try:
        httpx.delete(
            f"{url}/daily_usage?org_id=eq.{dev_org}",
            headers=headers,
            timeout=10,
        )
        httpx.post(
            f"{url}/daily_usage",
            headers={**headers, "Prefer": "resolution=merge-duplicates"},
            json={
                "org_id": dev_org,
                "user_id": dev_user,
                "usage_date": today,
                "free_queries_used": 0,
                "byok_queries_used": 0,
            },
            timeout=10,
        )
    except Exception:
        pass


@pytest.fixture(autouse=True)
def reset_supabase_daily_usage(request):
    """Reset Supabase dev org quota before integration tests if markers/environment allow."""
    is_integration = any(
        "integration" in getattr(mark, "name", "") for mark in getattr(request.node, "marks", [])
    ) or "integration" in str(getattr(request.node, "fspath", ""))
    if is_integration:
        _supabase_dev_org_reset()
    yield
    if is_integration:
        _supabase_dev_org_reset()
