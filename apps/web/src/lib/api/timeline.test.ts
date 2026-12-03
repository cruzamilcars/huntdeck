/**
 * Unit tests for the verdict-timeline client (drift + freshness flags).
 * fetch is mocked; no network, no backend required.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

import { fetchTimeline } from "@/lib/api/investigations";
import type { SessionContext } from "@/lib/api/session";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

function mockFetchOnce(jsonBody: unknown, ok = true, status = 200) {
  const json = vi.fn().mockResolvedValue(jsonBody);
  const response = { ok, status, json } as unknown as Response;
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
  return { fetchMock: globalThis.fetch as unknown as ReturnType<typeof vi.fn>, json };
}

function timelineFixture() {
  return {
    ioc: "evil.example",
    ioc_type: "domain",
    generated_at: "2026-12-03T00:00:00+00:00",
    investigations: 2,
    first_seen: "2026-11-25T00:00:00+00:00",
    last_seen: "2026-12-02T00:00:00+00:00",
    freshness_ttl_hours: 72,
    stale: false,
    revalidate_hint: null,
    first_severity: "low",
    latest_severity: "critical",
    first_score: 18,
    latest_score: 95,
    score_delta: 77,
    drift: "escalated",
    points: [
      { created_at: "2026-11-25T00:00:00+00:00", risk_score: 18, severity: "low" },
      { created_at: "2026-12-02T00:00:00+00:00", risk_score: 95, severity: "critical" },
    ],
  };
}

describe("fetchTimeline", () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
  });

  it("requests the encoded IOC timeline and returns drift data", async () => {
    const { fetchMock } = mockFetchOnce(timelineFixture());

    const payload = await fetchTimeline("evil.example", null, 20);

    expect(fetchMock).toHaveBeenCalledOnce();
    const [url] = fetchMock.mock.calls[0] as [string, RequestInit?];
    expect(url).toBe(
      `${API_BASE_URL}/api/v1/investigations/timeline?ioc=evil.example&limit=20`
    );
    expect(payload.drift).toBe("escalated");
    expect(payload.score_delta).toBe(77);
    expect(payload.points).toHaveLength(2);
  });

  it("URL-encodes IOCs with special characters", async () => {
    const { fetchMock } = mockFetchOnce(timelineFixture());

    await fetchTimeline("https://evil.example/p?q=1", null, 5);

    const [url] = fetchMock.mock.calls[0] as [string, RequestInit?];
    expect(url).toContain("ioc=https%3A%2F%2Fevil.example%2Fp%3Fq%3D1");
  });

  it("forwards session auth headers when a session is present", async () => {
    mockFetchOnce(timelineFixture());

    const session: SessionContext = {
      accessToken: "test-jwt",
      email: null,
      orgId: "org-1",
    };
    await fetchTimeline("8.8.8.8", session);

    const [, init] = (globalThis.fetch as unknown as ReturnType<typeof vi.fn>)
      .mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers.Authorization).toBe("Bearer test-jwt");
    expect(headers["X-Org-Id"]).toBe("org-1");
  });

  it("throws the API detail message on failure", async () => {
    mockFetchOnce({ detail: "Unsupported or malformed IOC." }, false, 422);

    await expect(fetchTimeline("not an ioc")).rejects.toThrow(
      "Unsupported or malformed IOC."
    );
  });
});
