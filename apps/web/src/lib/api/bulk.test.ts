/**
 * Unit tests for the bulk triage client: input parsing (split/dedup/cap)
 * and the bulk endpoint call. fetch is mocked; no network, no backend.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  investigateBulk,
  MAX_BULK_IOCS,
  parseBulkInput,
} from "@/lib/api/investigations";
import type { SessionContext } from "@/lib/api/session";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

function mockFetchOnce(jsonBody: unknown, ok = true, status = 200) {
  const json = vi.fn().mockResolvedValue(jsonBody);
  const response = { ok, status, json } as unknown as Response;
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
  return { fetchMock: globalThis.fetch as unknown as ReturnType<typeof vi.fn>, json };
}

describe("parseBulkInput", () => {
  it("splits on newlines, commas, semicolons and tabs", () => {
    const parsed = parseBulkInput("1.2.3.4\nevil.example; good.example,\t8.8.8.8");
    expect(parsed.iocs).toEqual(["1.2.3.4", "evil.example", "good.example", "8.8.8.8"]);
    expect(parsed.total).toBe(4);
    expect(parsed.truncated).toBe(false);
  });

  it("trims whitespace and drops empty entries", () => {
    const parsed = parseBulkInput("  1.2.3.4  \n\n\n   \n  evil.example  ");
    expect(parsed.iocs).toEqual(["1.2.3.4", "evil.example"]);
    expect(parsed.total).toBe(2);
  });

  it("dedups case-insensitively keeping first-seen casing", () => {
    const parsed = parseBulkInput("EVIL.example\nevil.EXAMPLE\nEvil.Example");
    expect(parsed.iocs).toEqual(["EVIL.example"]);
    expect(parsed.total).toBe(3);
    expect(parsed.truncated).toBe(false);
  });

  it("caps at MAX_BULK_IOCS and flags truncation", () => {
    const many = Array.from({ length: MAX_BULK_IOCS + 5 }, (_, i) => `host${i}.example`);
    const parsed = parseBulkInput(many.join("\n"));
    expect(parsed.iocs).toHaveLength(MAX_BULK_IOCS);
    expect(parsed.total).toBe(MAX_BULK_IOCS + 5);
    expect(parsed.truncated).toBe(true);
    // First-seen order preserved (never drops the top of the alert list).
    expect(parsed.iocs[0]).toBe("host0.example");
  });

  it("returns empty for blank input", () => {
    expect(parseBulkInput("")).toEqual({ iocs: [], total: 0, truncated: false });
    expect(parseBulkInput(" \n\t , ; ").total).toBe(0);
  });

  it("honors a custom cap", () => {
    const parsed = parseBulkInput("a.example\nb.example", 1);
    expect(parsed.iocs).toEqual(["a.example"]);
    expect(parsed.truncated).toBe(true);
  });
});

describe("investigateBulk", () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
  });

  it("posts the parsed iocs to the bulk endpoint with auth headers", async () => {
    const payload = {
      results: [
        {
          ioc: { raw: "1.2.3.4", normalized: "1.2.3.4", type: "ipv4" },
          risk: { score: 10, severity: "low" },
          modules: {},
          mappings: {},
          playbooks: [],
          sources: ["rdap"],
          mcp_servers_queried: [],
          used_byok: false,
          quota: {},
        },
      ],
      errors: [{ ioc: "bogus", status: 422, detail: "Unsupported or malformed IOC." }],
      summary: { requested: 2, unique: 2, succeeded: 1, failed: 1 },
    };
    const { fetchMock } = mockFetchOnce(payload);
    const session = { accessToken: "tok", orgId: "org-1" } as unknown as SessionContext;

    const bulk = await investigateBulk(["1.2.3.4", "bogus"], session);

    expect(bulk.summary).toEqual({ requested: 2, unique: 2, succeeded: 1, failed: 1 });
    expect(bulk.errors[0]).toEqual({
      ioc: "bogus",
      status: 422,
      detail: "Unsupported or malformed IOC.",
    });
    expect(fetchMock).toHaveBeenCalledWith(
      `${API_BASE_URL}/api/v1/investigations/bulk`,
      expect.objectContaining({
        method: "POST",
        headers: expect.objectContaining({
          "Content-Type": "application/json",
          Authorization: "Bearer tok",
          "X-Org-Id": "org-1",
        }),
      })
    );
  });

  it("throws the backend detail on failure", async () => {
    mockFetchOnce({ detail: "Too many IOCs." }, false, 422);
    await expect(investigateBulk(["x.example"])).rejects.toThrow("Too many IOCs.");
  });
});
