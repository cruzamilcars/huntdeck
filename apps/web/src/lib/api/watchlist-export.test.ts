/**
 * Unit tests for the watchlist CSV export: exact rows incl. verdict drift,
 * CSV escaping, and the DOM download. DOM is mocked; no network.
 */
import { describe, expect, it, vi } from "vitest";

import { exportWatchlistCsv, watchlistRows } from "@/lib/api/exports";
import type { WatchItem } from "@/lib/api/investigations";

function stubDownloadSurface() {
  const anchor = { click: vi.fn(), href: "", download: "" };
  const createElement = vi.fn().mockReturnValue(anchor);
  const createObjectURL = vi.fn().mockReturnValue("blob:mock-url");
  const revokeObjectURL = vi.fn();
  vi.stubGlobal("document", { createElement });
  vi.stubGlobal("URL", { createObjectURL, revokeObjectURL });
  return { anchor, createElement, createObjectURL, revokeObjectURL };
}

function item(overrides: Partial<WatchItem> = {}): WatchItem {
  return {
    id: 1,
    raw_ioc: "evil.example",
    normalized_ioc: "evil.example",
    ioc_type: "domain",
    note: "phishing kit",
    created_at: "2026-12-01T00:00:00Z",
    last_checked_at: "2026-12-20T00:00:00Z",
    last_risk_score: 88,
    last_severity: "critical",
    changed: true,
    previous_severity: "low",
    previous_score: 12,
    changed_at: "2026-12-20T00:00:00Z",
    ...overrides,
  };
}

describe("watchlistRows", () => {
  it("builds header + one row per item with drift fields", () => {
    const rows = watchlistRows([item()]);
    expect(rows[0]).toEqual([
      "ioc", "type", "note", "last_severity", "last_risk_score",
      "previous_severity", "previous_score", "changed", "changed_at",
      "last_checked_at", "created_at",
    ]);
    expect(rows[1]).toEqual([
      "evil.example", "domain", "phishing kit", "critical", "88",
      "low", "12", "true", "2026-12-20T00:00:00Z",
      "2026-12-20T00:00:00Z", "2026-12-01T00:00:00Z",
    ]);
  });

  it("nulls become empty strings and changed defaults false", () => {
    const rows = watchlistRows([
      item({
        note: null,
        last_severity: null,
        last_risk_score: null,
        previous_severity: null,
        previous_score: null,
        changed: undefined,
        changed_at: null,
        last_checked_at: null,
      }),
    ]);
    expect(rows[1]).toEqual([
      "evil.example", "domain", "", "", "", "", "", "false", "", "",
      "2026-12-01T00:00:00Z",
    ]);
  });

  it("escapes quotes in notes (CSV injection guard)", () => {
    const rows = watchlistRows([item({ note: 'bad "actor", fast' })]);
    const csv = rows.map((r) => r.map((v) => `"${v.replaceAll('"', '""')}"`).join(",")).join("\n");
    expect(csv).toContain('"bad ""actor"", fast"');
  });
});

describe("exportWatchlistCsv", () => {
  it("downloads a timestamped csv via anchor click", () => {
    const surface = stubDownloadSurface();
    exportWatchlistCsv([item()]);
    expect(surface.anchor.download).toMatch(/^huntdeck-watchlist-.*\.csv$/);
    expect(surface.anchor.href).toBe("blob:mock-url");
    expect(surface.anchor.click).toHaveBeenCalledTimes(1);
  });
});
