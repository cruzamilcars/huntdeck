# HuntDeck

[![CI](https://img.shields.io/github/actions/workflow/status/cruzamilcars/huntdeck/ci.yml?branch=main&label=CI)](https://github.com/cruzamilcars/huntdeck/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![Next.js 16](https://img.shields.io/badge/next.js-16-black.svg)](https://nextjs.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Tactical terminal for IOC investigation: paste an indicator, get one normalized report in seconds.**
HuntDeck orchestrates 25 threat-intel and on-chain MCP providers behind a
single FastAPI contract — risk score, MITRE ATT&CK / NIST / ISO mappings,
analyst playbooks, relationship graph, TXT/CSV/STIX export — with a Next.js
console, daily freemium quota, Supabase auth, and BYOK.

## Why it exists

Analysts juggle VirusTotal, Shodan, AbuseIPDB, urlscan, and breach databases
by hand, then translate findings into framework mappings and next steps
manually. HuntDeck runs all of them through one MCP-style adapter layer,
normalizes the evidence into one JSON contract, and tells you what to do
next — with your own keys, locally, never sending data anywhere else.

## Key features

- **25 real provider adapters** (verified in `apps/api/app/agents/mcp/`):
  VirusTotal, Shodan, AbuseIPDB, RDAP, urlscan.io, HIBP, OpenCNAM, AlienVault
  OTX, GreyNoise, URLhaus, IntelX, Hunter.io, crt.sh, ThreatFox, MISP,
  OpenCTI, Etherscan, Blockscout, mempool.space, GoPlus Security,
  Dexscreener, Solana RPC, Social Presence, CISA KEV, FIRST EPSS. Keyed
  providers fall back to deterministic mocks when their env var is unset;
  **eleven are live with no key at all** (RDAP, urlscan anonymous, Social
  Presence, crt.sh, Blockscout, mempool.space, GoPlus, Dexscreener, Solana
  RPC, CISA KEV, FIRST EPSS).
- **One IOC parser** - IPv4/IPv6, domain, URL, MD5/SHA-1/SHA-256, email,
  phone, social handle, CVE IDs, EVM/Bitcoin/Solana wallets, tx hashes,
  ENS names.
- **Tactical JSON contract** — risk score, reputation modules, geolocation,
  relationship graph, community reports, MITRE ATT&CK techniques, tiered
  NIST CSF 2.0 and ISO 27001 controls, analyst playbooks per IOC type.
- **Bulk triage** — `POST /api/v1/investigations/bulk` (up to 25 IOCs,
  per-item errors) and `POST /api/v1/investigations/bulk/text` (paste raw
  alert text; parsed server-side with the same rules as the console).
- **Exports** — server-side `GET /api/v1/investigations/export?format=txt|csv|stix`
  (STIX 2.1 bundles for SIEM/TIP ingestion), plus PDF/CSV from the console;
  `X-API-Key` service keys for CI/SIEM.
- **Watchlist auto-recheck** — tracked IOCs refresh on a TTL, quota-bounded.
- **Threat trends + freshness** — `GET /api/v1/investigations/trending` and
  `?timeline=ioc` verdict drift; stale verdicts carry a revalidate hint.
- **Provider transparency** — `GET /api/v1/system/providers` reports each
  adapter's mode (`real`/`mock`) and which env var unlocks it.
- **Quota, rate limits, security headers** — `DAILY_FREE_QUOTA` (default
  10/day), per-IP and per-service-key rate limits, fail-closed JWT auth,
  history retention (`INVESTIGATION_RETENTION_DAYS`, default 90).
- **SQLite by default, Supabase optional** — quota and history survive
  restarts with zero external services; set Supabase env vars to switch to
  PostgREST persistence with atomic quota reservation.

## Architecture

```mermaid
flowchart LR
    W[Next.js console<br/>apps/web] -->|JWT / X-API-Key| A[FastAPI<br/>apps/api]
    A --> P[IOC parser<br/>domain/ioc]
    A --> O[Orchestrator<br/>quota + cache]
    O --> M[MCP adapter layer<br/>25 providers]
    M --> S[(SQLite / Supabase)]
    O --> J[Normalized tactical JSON<br/>risk · modules · mappings]
    J --> E[TXT / CSV / STIX / PDF]
```

- `apps/api` — FastAPI: IOC parsing, MCP client protocol + mock providers,
  quota service, orchestrator, security headers, rate limiting.
- `apps/web` — Next.js App Router: terminal-style console, result panels,
  export UI, Supabase auth.
- `supabase/migrations/` — versioned SQL (schema, RLS, quota RPCs, API keys).

Full details: [`docs/architecture.md`](docs/architecture.md).

## Quick start

Runs with **no external accounts**: mock providers return deterministic
telemetry and auth is optional in local dev.

```bash
# 1. Backend
cd apps/api
pip install -e ".[dev]"                    # or: python -m venv .venv first
python -m uvicorn app.main:app --reload    # or: npm run dev:api from repo root

# 2. Frontend (repo root)
npm ci
npm run dev:web                            # http://localhost:3000
```

Open http://localhost:3000, paste an IOC (e.g. `8.8.8.8`,
`example.com`, `44d88612fea8a8f36de82e1278abb02f`), hit **Investigate**.

### Docker

```bash
docker compose -f infra/docker/docker-compose.yml up --build
# web  -> http://localhost:3000
# api  -> http://localhost:8000/health
```

### Verify it works

```bash
curl http://localhost:8000/health
# {"status":"ok"}

curl -X POST http://localhost:8000/api/v1/investigations \
  -H "Content-Type: application/json" -d '{"ioc":"8.8.8.8"}'
```

### Make every adapter real

```bash
# from apps/api — probes each configured integration against its live API
python scripts/verify-integrations.py
pytest -m integration                       # same checks as contract tests
```

## API surface (verified routes)

| Method & path | Purpose |
| --- | --- |
| `POST /api/v1/investigations` | Investigate one IOC |
| `POST /api/v1/investigations/bulk` | Up to 25 IOCs, per-item errors |
| `POST /api/v1/investigations/bulk/text` | Paste raw text; parsed server-side |
| `GET /api/v1/investigations/history` / `?stats` | Saved investigations, dashboard metrics |
| `GET /api/v1/investigations/trending` / `?timeline=ioc` | Trends and verdict drift |
| `GET /api/v1/investigations/export?format=txt\|csv\|stix` | SIEM/TIP ingestion (accepts `X-API-Key`) |
| `POST /api/v1/investigations/export/bulk` | Multi-IOC export |
| `GET /api/v1/system/providers` | Per-adapter `real`/`mock` status |
| `GET /api/v1/system/metrics` | Service metrics |
| `GET /health` | Liveness |

Interactive docs at `http://localhost:8000/docs` (FastAPI/OpenAPI).

## Configuration

Copy [`.env.example`](.env.example) and split the variables into the files
each app reads: `apps/api/.env` (runtime) and `apps/web/.env.local`
(`NEXT_PUBLIC_*` are inlined at build time). Never commit those files.

| Variable | Purpose |
| --- | --- |
| `SUPABASE_URL` / `SUPABASE_SERVICE_ROLE_KEY` / `SUPABASE_JWT_SECRET` | Server-side Supabase: persistence, auth, Vault BYOK. Unset = SQLite + optional dev auth. |
| `ALLOW_DEV_AUTH` | Fail-closed guard: without `SUPABASE_JWT_SECRET`, authenticated routes answer `503` unless this is `1` (local dev only). |
| `NEXT_PUBLIC_SUPABASE_URL` / `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Frontend auth client. |
| `NEXT_PUBLIC_API_BASE_URL` | Where the web app calls the API (default `http://localhost:8000`). |
| `API_CORS_ORIGINS` | Allowed CORS origins, comma-separated. |
| `DAILY_FREE_QUOTA` | Free investigations per user/org per day (default `10`). |
| `RATE_LIMIT_PER_MINUTE` / `SERVICE_RATE_LIMIT_PER_MINUTE` | Per-IP (60) / per-service-key (300) limits. |
| `DATABASE_PATH` | Local durable store (default `data/huntdeck.db`). |
| `SUPABASE_URL` + `SUPABASE_SERVICE_ROLE_KEY` | Both set → Supabase store with atomic quota RPC (`reserve_daily_usage`). |
| `MCP_MOCK_ALL` | Force every provider to the deterministic mock (CI/E2E/dev). |
| `WEBHOOK_URL` / `WEBHOOK_SIGNING_SECRET` | Verdict-drift webhook, HMAC-SHA256 signed (`X-HuntDeck-Signature`). |
| `WATCHLIST_RECHECK_TTL_HOURS` / `WATCHLIST_RECHECK_MAX` | Auto-recheck cadence (24 h) and cap per listing (3). |
| `INVESTIGATION_RETENTION_DAYS` | History retention at startup (default `90`, `0` = forever). |
| `*_API_KEY` | One per provider (VirusTotal, Shodan, AbuseIPDB, HIBP, …). Unset → mock. Keys for platform-funded quota only — BYOK keys live in Supabase Vault, never in this file. |

Full list with per-provider notes: [`.env.example`](.env.example).

### Authentication and BYOK (optional)

Apply `supabase/migrations/*.sql` to a Supabase project, set the env vars,
restart both apps: `/login` and `/register` activate and investigation calls
carry the session JWT, scoped per organization. BYOK keys are written through
`create_user_api_key()` (encrypted in Vault) — the frontend never sees them.

### Service API keys (no Supabase needed)

```bash
cd apps/api
python -m app.cli apikey create --name ci-bot --org dev-org
# plaintext printed once; only the SHA-256 hash is stored
```

Use as `X-API-Key` or Bearer on the export endpoints — curl recipes and
Splunk / Elastic / Sentinel / MISP / OpenCTI ingestion in
[`docs/export-ingestion.md`](docs/export-ingestion.md).

## Development

```bash
npm ci
git config core.hooksPath .githooks   # one-time: pre-push gate

npm run lint        # eslint
npm run test:web    # vitest
npm run build:web   # next build
cd apps/api && ruff check . && ruff format --check . && python -m pytest
npm run test:e2e    # playwright
```

CI (GitHub Actions, every push/PR): **API** (ruff + pytest), **Web**
(eslint + vitest + next build), **E2E** (Playwright against the production
build), **Docker** (image builds + compose config). `.cirrus.yml` mirrors
the workflow as redundancy.

Project conventions: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

See [SECURITY.md](SECURITY.md) — vulnerability reporting, Vault usage, RLS,
rate limits, and operational notes. This tool is for authorized security
operations only.

## License

[MIT](LICENSE) © HuntDeck contributors

## Related Open-Source Projects

- [autotier](https://github.com/cruzamilcars/autotier) — LLM model router for AI coding agents: cheap model first, escalate on failure.
- [netfix](https://github.com/cruzamilcars/netfix) — lightweight local network diagnostics and repair for Windows/macOS.
