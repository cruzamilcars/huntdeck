/**
 * Unit tests for the threat-trends client (market view + freshness flags).
 * fetch is mocked; no network, no backend required.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

import { fetchTrending } from "@/lib/api/investigations";
import type { SessionContext } from "@/lib/api/session";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

function mockFetchOnce(jsonBody: unknown, ok = true, status = 200) {
  const json = vi.fn().mockResolvedValue(jsonBody);
  const response = { ok, status, json } as unknown as Response;
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
  return { fetchMock: globalThis.fetch as unknown as ReturnType<typeof vi.fn>, json };
}

function trendingFixture() {
  return {
    window_days: 7,
    generated_at: "2026-12-02T00:00:00+00:00",
    total_in_window: 3,
    freshness_ttl_hours: 72,
    trends: [
      {
        ioc: "evil.example",
        ioc_type: "domain",
        count: 2,
        first_seen: "2026-11-25T00:00:00+00:00",
        last_seen: "2026-11-26T00:00:00+00:00",
        latest_severity: "high",
        latest_score: 82,
        escalated: true,
        stale: true,
        revalidate_hint: "Verdict older than 72h — re-investigate.",
      },
    ],
    rising_techniques: [{ id: "T1595", name: "Active Scanning", count: 2 }],
    severity_momentum: {
      recent_high_critical: 2,
      previous_high_critical: 0,
      delta: 2,
    },
  };
}

describe("fetchTrending", () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
  });

  it("requests the trending window and returns freshness flags", async () => {
    const { fetchMock } = mockFetchOnce(trendingFixture());

    const payload = await fetchTrending(null, 7, 10);

    expect(fetchMock).toHaveBeenCalledOnce();
    const [url] = fetchMock.mock.calls[0] as [string, RequestInit?];
    expect(url).toBe(`${API_BASE_URL}/api/v1/investigations/trending?days=7&limit=10`);
    expect(payload.trends[0].stale).toBe(true);
    expect(payload.trends[0].revalidate_hint).toContain("re-investigate");
    expect(payload.severity_momentum.delta).toBe(2);
  });

  it("forwards session auth headers when a session is present", async () => {
    mockFetchOnce(trendingFixture());

    const session: SessionContext = {
      accessToken: "test-jwt",
      email: null,
      orgId: "org-1",
    };
    await fetchTrending(session, 14, 5);

    const [, init] = (globalThis.fetch as unknown as ReturnType<typeof vi.fn>)
      .mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers.Authorization).toBe("Bearer test-jwt");
    expect(headers["X-Org-Id"]).toBe("org-1");
  });

  it("throws the API detail message on failure", async () => {
    mockFetchOnce({ detail: "Request failed." }, false, 500);

    await expect(fetchTrending()).rejects.toThrow("Request failed.");
  });
});
