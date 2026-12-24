/**
 * Unit tests for the bulk triage CSV export: exact rows for ok results and
 * errors, CSV escaping, and the DOM download. DOM is mocked; no network.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

import { bulkTriageRows, downloadBulkStixExport, exportBulkCsv } from "@/lib/api/exports";
import type { BulkResponse } from "@/lib/api/investigations";
import type { InvestigationResponse } from "@/lib/api/types";

function stubDownloadSurface() {
  const anchor = { click: vi.fn(), href: "", download: "" };
  const createElement = vi.fn().mockReturnValue(anchor);
  const createObjectURL = vi.fn().mockReturnValue("blob:mock-url");
  const revokeObjectURL = vi.fn();
  vi.stubGlobal("document", { createElement });
  vi.stubGlobal("URL", { createObjectURL, revokeObjectURL });
  return { anchor, createElement, createObjectURL, revokeObjectURL };
}

function okResult(ioc: string, overrides: Partial<InvestigationResponse> = {}): InvestigationResponse {
  return {
    ioc: { raw: ioc, normalized: ioc, type: "ipv4" },
    risk: { score: 90, severity: "critical" },
    modules: {},
    mappings: { mitre_attack: [{ id: "T1595", name: "Active Scanning" }] },
    playbooks: [],
    sources: ["virustotal", "rdap"],
    mcp_servers_queried: [],
    used_byok: true,
    quota: {},
    ...overrides,
  } as InvestigationResponse;
}

function bulkFixture(): BulkResponse {
  return {
    results: [okResult("1.2.3.4"), okResult("evil.example", {
      ioc: { raw: "evil.example", normalized: "evil.example", type: "domain" },
      sources: ["otx"],
      mappings: { mitre_attack: [] },
      used_byok: false,
    } as unknown as InvestigationResponse)],
    errors: [{ ioc: "bogus", status: 422, detail: 'Bad "IOC" here' }],
    summary: { requested: 3, unique: 3, succeeded: 2, failed: 1 },
  };
}

describe("bulkTriageRows", () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
  });

  it("builds one row per ok result with sources and mitre joined", () => {
    const rows = bulkTriageRows(bulkFixture());
    expect(rows[0]).toEqual([
      "ioc", "ioc_type", "risk_score", "severity", "sources", "mitre",
      "used_byok", "status", "detail",
    ]);
    expect(rows[1]).toEqual([
      "1.2.3.4", "ipv4", "90", "critical", "virustotal;rdap", "T1595",
      "true", "ok", "",
    ]);
    expect(rows[2]).toEqual([
      "evil.example", "domain", "90", "critical", "otx", "",
      "false", "ok", "",
    ]);
  });

  it("appends error rows with status and detail", () => {
    const rows = bulkTriageRows(bulkFixture());
    expect(rows[3][0]).toBe("bogus");
    expect(rows[3][7]).toBe("422");
    expect(rows[3][8]).toContain("Bad");
  });

  it("escapes quotes for CSV safety", () => {
    const csv = bulkTriageRows(bulkFixture())
      .map((row) => row.map((v) => `"${v.replaceAll('"', '""')}"`).join(","))
      .join("\n");
    expect(csv).toContain('"Bad ""IOC"" here"');
  });
});

describe("downloadBulkStixExport", () => {
  it("posts iocs to the bulk stix endpoint and downloads the bundle", async () => {
    const surface = stubDownloadSurface();
    const blob = vi.fn().mockResolvedValue(new Blob(["{}"]));
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      headers: {
        get: (n: string) =>
          n.toLowerCase() === "content-disposition"
            ? 'attachment; filename="huntdeck-bulk-20261221.stix"'
            : null,
      },
      blob,
    });
    vi.stubGlobal("fetch", fetchMock);

    await downloadBulkStixExport(["1.2.3.4", "evil.example"]);

    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining("/api/v1/investigations/export/bulk"),
      expect.objectContaining({ method: "POST" })
    );
    expect(surface.anchor.download).toBe("huntdeck-bulk-20261221.stix");
    expect(surface.anchor.click).toHaveBeenCalledTimes(1);
  });
});

describe("exportBulkCsv", () => {
  it("downloads a timestamped csv via an anchor click", () => {
    const surface = stubDownloadSurface();
    exportBulkCsv(bulkFixture());
    expect(surface.createElement).toHaveBeenCalledWith("a");
    expect(surface.anchor.download).toMatch(/^huntdeck-bulk-triage-.*\.csv$/);
    expect(surface.anchor.href).toBe("blob:mock-url");
    expect(surface.anchor.click).toHaveBeenCalledTimes(1);
    expect(surface.revokeObjectURL).toHaveBeenCalledWith("blob:mock-url");
  });

  it("neutralizes formula injection in cells (CWE-1236)", async () => {
    const surface = stubDownloadSurface();
    const bulk = bulkFixture();
    bulk.errors.push({
      ioc: "=cmd|'/c calc'!A0",
      status: 422,
      detail: "@SUM(1+1)",
    });
    exportBulkCsv(bulk);

    const blob = surface.createObjectURL.mock.calls[0][0] as Blob;
    const csv = await blob.text();
    // El prefijo apostrofo hace la celda literal en Excel/LibreOffice
    // sin perder el dato crudo del IOC que fallo el parser.
    expect(csv).toContain(`"'=cmd|'/c calc'!A0"`);
    expect(csv).toContain(`"'@SUM(1+1)"`);
    // Una celda sin signo especial queda intacta.
    expect(csv).toContain(`"1.2.3.4"`);
  });
});
