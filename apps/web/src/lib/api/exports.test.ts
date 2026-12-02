/**
 * Unit tests for server-side export downloads (TXT/STIX for SIEM/TIP
 * ingestion). fetch and the DOM download helpers are mocked; no network,
 * no backend required.
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

import { downloadServerExport } from "@/lib/api/exports";
import type { SessionContext } from "@/lib/api/session";

const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

function mockAnchor() {
  const click = vi.fn();
  return { click, href: "", download: "" };
}

function stubDownloadSurface() {
  const anchor = mockAnchor();
  const createElement = vi.fn().mockReturnValue(anchor);
  const createObjectURL = vi.fn().mockReturnValue("blob:mock-url");
  const revokeObjectURL = vi.fn();
  vi.stubGlobal("document", { createElement });
  vi.stubGlobal("URL", { createObjectURL, revokeObjectURL });
  return { anchor, createElement, createObjectURL, revokeObjectURL };
}

function mockFetchOk(options: {
  blobText?: string;
  disposition?: string | null;
} = {}) {
  const disposition =
    "disposition" in options
      ? options.disposition
      : 'attachment; filename="huntdeck-8.8.8.8-ipv4.stix"';
  const headers = {
    get: (name: string) =>
      name.toLowerCase() === "content-disposition" ? disposition : null,
  };
  const blob = vi.fn().mockResolvedValue(new Blob([options.blobText ?? "{}"]));
  const response = { ok: true, status: 200, headers, blob } as unknown as Response;
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
  return { fetchMock: globalThis.fetch as unknown as ReturnType<typeof vi.fn> };
}

describe("downloadServerExport", () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
  });

  it("requests the stix bundle for the raw IOC and downloads the server filename", async () => {
    const { fetchMock } = mockFetchOk();
    const { anchor, createObjectURL, revokeObjectURL } = stubDownloadSurface();

    await downloadServerExport("8.8.8.8", "stix");

    expect(fetchMock).toHaveBeenCalledOnce();
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(
      `${API_BASE_URL}/api/v1/investigations/export?ioc=8.8.8.8&format=stix`
    );
    expect((init.headers as Record<string, string>).Authorization).toBeUndefined();
    expect(createObjectURL).toHaveBeenCalledOnce();
    expect(anchor.download).toBe("huntdeck-8.8.8.8-ipv4.stix");
    expect(anchor.click).toHaveBeenCalledOnce();
    expect(revokeObjectURL).toHaveBeenCalledOnce();
  });

  it("url-encodes defanged IOCs and forwards session auth headers", async () => {
    const { fetchMock } = mockFetchOk({
      disposition: 'attachment; filename="huntdeck-evil.com-domain.txt"',
    });
    stubDownloadSurface();

    const session: SessionContext = {
      accessToken: "test-jwt",
      email: null,
      orgId: "org-1",
    };
    await downloadServerExport("evil[.]com", "txt", session);

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("ioc=evil%5B.%5Dcom&format=txt");
    const headers = init.headers as Record<string, string>;
    expect(headers.Authorization).toBe("Bearer test-jwt");
  });

  it("falls back to a default filename when the disposition header is missing", async () => {
    mockFetchOk({ disposition: null });
    const { anchor } = stubDownloadSurface();

    await downloadServerExport("8.8.8.8", "csv");

    expect(anchor.download).toBe("huntdeck-export.csv");
  });

  it("throws the API detail message on failure without triggering a download", async () => {
    const json = vi.fn().mockResolvedValue({ detail: "Daily free quota exhausted." });
    const response = { ok: false, status: 402, json } as unknown as Response;
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(response));
    const createElement = vi.fn();
    vi.stubGlobal("document", { createElement });

    await expect(downloadServerExport("8.8.8.8", "stix")).rejects.toThrow(
      "Daily free quota exhausted."
    );
    expect(createElement).not.toHaveBeenCalled();
  });
});
