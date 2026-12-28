import { describe, expect, it } from "vitest";

import nextConfig from "../../next.config";

// El console servia HTML sin proteccion de framing: login/register con
// Supabase eran embebibles en un iframe ajeno (clickjacking, CWE-1021).
// Los headers viven en next.config.ts y son la unica barrera del lado web.
//
// Frontera deliberada (no testear): default-src/script-src/connect-src no
// se declaran — dependen de env de deploy y de middleware con nonce; una
// CSP fija aqui romperia deploys con otros dominios de Supabase/API.

async function headersFor(path: string): Promise<Record<string, string>> {
  const config = nextConfig as {
    headers?: () => Promise<{ source: string; headers: { key: string; value: string }[] }[]>;
  };
  if (!config.headers) throw new Error("next.config.ts sin headers()");
  const all = await config.headers();
  for (const entry of all) {
    if (entry.source === path) {
      return Object.fromEntries(entry.headers.map((h) => [h.key, h.value]));
    }
  }
  return {};
}

describe("Security headers del console (next.config.ts)", () => {
  it("aplican a todas las rutas (source /:path*)", () => {
    const config = nextConfig as {
      headers?: () => Promise<{ source: string }[]>;
    };
    expect(config.headers).toBeDefined();
  });

  it("cierran el framing: frame-ancestors 'none' + X-Frame-Options DENY", async () => {
    const headers = await headersFor("/:path*");
    expect(headers["Content-Security-Policy"]).toContain("frame-ancestors 'none'");
    expect(headers["X-Frame-Options"]).toBe("DENY");
  });

  it("conservan el hardening estandar sin tocar fetch/scripts", async () => {
    const headers = await headersFor("/:path*");
    expect(headers["X-Content-Type-Options"]).toBe("nosniff");
    expect(headers["Referrer-Policy"]).toBe("no-referrer");
    expect(headers["Permissions-Policy"]).toContain("geolocation=()");
    // Directivas seguras (no heredan ni afectan a fetch/scripts).
    expect(headers["Content-Security-Policy"]).toContain("object-src 'none'");
    expect(headers["Content-Security-Policy"]).toContain("base-uri 'none'");
    // La frontera: sin default-src/script-src/connect-src fijos.
    expect(headers["Content-Security-Policy"]).not.toContain("default-src");
    expect(headers["Content-Security-Policy"]).not.toContain("script-src");
    expect(headers["Content-Security-Policy"]).not.toContain("connect-src");
  });
});
