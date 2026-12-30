/**
 * Idempotency-Key + retry automatico del cliente de investigacion.
 * El primer intento de un POST puede ejecutar la fan-out OSINT aunque la
 * respuesta se pierda (502/503/504/red): el retry usa LA MISMA key para que
 * el backend reproduzca el resultado sin volver a quemar cuota (#48/#49).
 * Los 4xx no reintentan (un error de validacion no se arregla repitiendolo).
 */
import { beforeEach, describe, expect, it, vi } from "vitest";

import { investigateBulk, investigateIoc, recheckWatchItem } from "@/lib/api/investigations";

function jsonResponse(jsonBody: unknown, ok = true, status = 200) {
  const json = vi.fn().mockResolvedValue(jsonBody);
  return { ok, status, json } as unknown as Response;
}

function fetchMock() {
  return globalThis.fetch as unknown as ReturnType<typeof vi.fn>;
}

beforeEach(() => {
  vi.unstubAllGlobals();
});

describe("Idempotency-Key del cliente de investigacion", () => {
  it("el bulk manda Idempotency-Key y reintenta 502 con la MISMA key", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ detail: "bad gateway" }, false, 502))
      .mockResolvedValueOnce(jsonResponse({ summary: { requested: 1 } }));
    vi.stubGlobal("fetch", fetchMock);

    const result = await investigateBulk(["8.8.8.8"]);

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const key1 = (fetchMock.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    const key2 = (fetchMock.mock.calls[1][1] as RequestInit).headers as Record<string, string>;
    expect(key1["Idempotency-Key"]).toBeTruthy();
    expect(key2["Idempotency-Key"]).toBe(key1["Idempotency-Key"]);
    expect(result).toEqual({ summary: { requested: 1 } });
  });

  it("el single reintenta fallo de red con la misma key", async () => {
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new TypeError("fetch failed"))
      .mockResolvedValueOnce(jsonResponse({ ioc: { normalized: "8.8.8.8" } }));
    vi.stubGlobal("fetch", fetchMock);

    const result = await investigateIoc("8.8.8.8");

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const key1 = (fetchMock.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    const key2 = (fetchMock.mock.calls[1][1] as RequestInit).headers as Record<string, string>;
    expect(key1["Idempotency-Key"]).toBe(key2["Idempotency-Key"]);
    expect(result).toEqual({ ioc: { normalized: "8.8.8.8" } });
  });

  it("502 dos veces agota el unico retry y lanza", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse({ detail: "bad gateway" }, false, 502));
    vi.stubGlobal("fetch", fetchMock);

    await expect(investigateBulk(["8.8.8.8"])).rejects.toThrow("bad gateway");
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("400 no reintenta: un error de validacion no se arregla repitiendolo", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse({ detail: "malformed" }, false, 400));
    vi.stubGlobal("fetch", fetchMock);

    await expect(investigateIoc("no es un ioc")).rejects.toThrow("malformed");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("el recheck de watchlist manda Idempotency-Key y reintenta 502 con la MISMA key", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse({ detail: "bad gateway" }, false, 502))
      .mockResolvedValueOnce(
        jsonResponse({ ioc: { normalized: "8.8.8.8" } })
      );
    vi.stubGlobal("fetch", fetchMock);

    const result = await recheckWatchItem("8.8.8.8");

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const url1 = fetchMock.mock.calls[0][0] as string;
    expect(url1).toContain("/api/v1/watchlist/8.8.8.8/recheck");
    const key1 = (fetchMock.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    const key2 = (fetchMock.mock.calls[1][1] as RequestInit).headers as Record<string, string>;
    expect(key1["Idempotency-Key"]).toBeTruthy();
    expect(key2["Idempotency-Key"]).toBe(key1["Idempotency-Key"]);
    expect(result).toEqual({ ioc: { normalized: "8.8.8.8" } });
  });
});
