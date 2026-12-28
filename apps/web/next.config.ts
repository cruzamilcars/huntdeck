import type { NextConfig } from "next";

// Headers de seguridad del console (se aplican a todas las rutas).
//
// El hueco que cierra: el console (login/register con Supabase, dashboard)
// servia HTML sin ninguna proteccion de framing — un login embebible en un
// <iframe> ajeno es el caso de texto del clickjacking (CWE-1021): overlay
// invisible encima y el usuario "escribe su password" en la pagina del
// atacante. frame-ancestors es la directiva moderna (cubre anidamiento
// multinivel); X-Frame-Options queda como fallback para navegadores viejos.
// Se entrega como HTTP header (los navegadores ignoran frame-ancestors en
// <meta http-equiv> por spec).
//
// Frontera deliberada: NO se declara default-src/script-src/connect-src —
// la app habla con NEXT_PUBLIC_SUPABASE_URL y NEXT_PUBLIC_API_BASE_URL
// (env de deploy, fetch desde el navegador) y una CSP estricta de
// script/connect exige middleware con nonce (Next 15) y connect-src
// derivado de env en runtime. Fijarlas aqui romperia deploys con otros
// dominios. Directivas sin interaccion con fetch/scripts: seguras hoy.
const securityHeaders = [
  { key: "X-Frame-Options", value: "DENY" },
  {
    key: "Content-Security-Policy",
    value: "frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
  },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "no-referrer" },
  {
    key: "Permissions-Policy",
    value: "geolocation=(), microphone=(), camera=()",
  },
];

const nextConfig: NextConfig = {
  reactStrictMode: true,
  output: "standalone",
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
