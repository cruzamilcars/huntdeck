# HuntDeck deployment & operations guide

How to take HuntDeck from a local clone to a running product. Three paths,
from fastest to most production-grade:

1. **Railway (recommended)** — one-click-ish deploy of both apps, Postgres
   optional, free tier available.
2. **Fly.io** — Docker-native, uses the repo's existing images.
3. **Docker Compose self-host** — full control, behind your own VPN/proxy.

All three paths run the same keyless core: 11 adapters are live without any
API keys (RDAP, urlscan.io, crt.sh, Social Presence, Blockscout,
mempool.space, GoPlus, Dexscreener, Solana RPC, CISA KEV, FIRST EPSS). Add provider keys later to
unlock the rest — see the README configuration table.

---

## 1. Railway

### 1.1 What you deploy

| Service | Directory | Start command | Port |
| --- | --- | --- | --- |
| huntdeck-api | `apps/api` | `uvicorn app.main:app --host 0.0.0.0 --port $PORT` | `$PORT` (auto) |
| huntdeck-web | repo root | `npm ci && npm run build:web && npm run start:web` | `$PORT` (auto) |

### 1.2 Steps

1. Push the repo to GitHub (already done if you cloned from there).
2. In Railway: **New Project → Deploy from GitHub repo**, add the two
   services from the same repo (monorepo: set **Root Directory** to
   `apps/api` for the API service and `/` for the web service).
3. API service settings:
   - **Start command**: `pip install -e ".[dev]" && uvicorn app.main:app --host 0.0.0.0 --port $PORT`
     (or build a Docker image from `infra/docker/Dockerfile.api`).
   - **Healthcheck path**: `/health`.
4. Web service settings:
   - Environment variable `NEXT_PUBLIC_API_BASE_URL=https://<your-api>.up.railway.app`
     (must be set **before** the first build — `NEXT_PUBLIC_*` is inlined at
     build time).
   - **Start command**: `npm ci && npm run build:web && npx next start -p $PORT`
     or use the Docker image `infra/docker/Dockerfile.web`.
5. Persistence: the default SQLite store writes to `data/huntdeck.db`
   inside the container — **ephemeral on Railway**. Attach a Railway Volume
   and mount it at `/app/data`, then set `DATABASE_PATH=/app/data/huntdeck.db`.
   (Alternatively switch to Supabase persistence, §4 — no volume needed.)
6. Generate a public domain for each service (Settings → Networking).

### 1.3 Environment variables (API)

Minimum keyless setup:

```bash
# None required - 11 adapters are live keyless.
```

Recommended baseline:

```bash
API_CORS_ORIGINS=https://<your-web>.up.railway.app   # comma-separated, no trailing slash
INVESTIGATION_RETENTION_DAYS=90                        # 0 disables retention
```

### 1.4 Post-deploy verification

```bash
curl https://<your-api>.up.railway.app/health          # {"status":"ok"}
curl -X POST https://<your-api>.up.railway.app/api/v1/investigations \
  -H "Content-Type: application/json" -d '{"ioc":"8.8.8.8"}'
# → unified tactical JSON; sources include the 11 keyless live providers
```

From `apps/api` against the deployed env: `python scripts/verify-integrations.py`
(with the deployed env vars exported locally) probes every configured
integration.

---

## 2. Fly.io

The repo already ships production Dockerfiles (`infra/docker/Dockerfile.api`,
`Dockerfile.web`) that CI builds on every push — reuse them:

```bash
fly launch --no-deploy --dockerfile infra/docker/Dockerfile.api --name huntdeck-api
fly launch --no-deploy --dockerfile infra/docker/Dockerfile.web --name huntdeck-web

# API: internal port 8000 (fly.toml services)
# Web : internal port 3000
# Web secrets (set BEFORE first deploy; inlined at build):
fly secrets set -a huntdeck-web NEXT_PUBLIC_API_BASE_URL=https://huntdeck-api.fly.dev
```

Persistence: `fly volumes create huntdeck_data --size 3` on the API app,
mount at `/data`, set `DATABASE_PATH=/data/huntdeck.db`.

---

## 3. Self-host (Docker Compose)

```bash
docker compose -f infra/docker/docker-compose.yml up --build -d
# web  → http://localhost:3000
# api  → http://localhost:8000/health
```

The compose file builds both images locally. For a team deployment:

- Put the compose stack behind your reverse proxy (Caddy/Traefik/nginx) with
  TLS; set `API_CORS_ORIGINS` to the public web origin.
- Mount a host directory at the API's `data/` path for durable SQLite, or
  point `DATABASE_PATH` at a mounted volume.
- Rotate service API keys with `python -m app.cli apikey create` inside the
  API container and distribute them to your SIEM/CI.

---

## 4. Supabase (auth + managed persistence, optional)

Switches the API from SQLite to PostgREST persistence and enables real user
accounts (`/login`, `/register`, per-org quota):

1. Create a project at supabase.com; note `Project URL`, `anon key`,
   `service_role key` (Settings → API).
2. Apply the migrations in order with the SQL editor or `psql`:
   `supabase/migrations/001_initial_schema.sql` … `009_*.sql`
   (RLS policies, Vault-backed BYOK RPCs, atomic quota RPC).
3. Set on the API service:
   ```bash
   SUPABASE_URL=https://<ref>.supabase.co
   SUPABASE_SERVICE_ROLE_KEY=<service-role>
   SUPABASE_JWT_SECRET=<JWT secret>          # Settings → API → JWT Settings
   ```
4. Set on the web service (build-time):
   ```bash
   NEXT_PUBLIC_SUPABASE_URL=https://<ref>.supabase.co
   NEXT_PUBLIC_SUPABASE_ANON_KEY=<anon>
   ```
5. Redeploy. `/register` now creates real users; investigations are scoped
   per organization; quota is enforced atomically via the RPC.

With Supabase you can drop the SQLite volume — the API no longer needs
local disk for persistence.

---

## 5. Adding provider keys (BYOK) later

Keys are plain environment variables on the API service — add them at any
time; the matching adapter switches from mock to live on the next request
(no restart needed for hosted platforms that hot-reload env, otherwise
restart the service). The dashboard "Provider status" panel and
`GET /api/v1/system/providers` always show the current live/mock state.

Free-tier quick wins: VirusTotal, urlscan.io, OTX, GreyNoise Community,
HIBP, IntelX (trial), Hunter.io, Etherscan. abuse.ch (URLhaus/ThreatFox)
keys at <https://auth.abuse.ch/>. Your own MISP/OpenCTI instances are
pointed with `MISP_URL`/`MISP_API_KEY` and `OPENCTI_URL`/`OPENCTI_API_KEY`.

## 6. Custom domain

Both Railway and Fly let you attach a domain per service. After attaching:
- Update `API_CORS_ORIGINS` on the API to the final web origin.
- Update `NEXT_PUBLIC_API_BASE_URL` on the web and rebuild (inlined).
- Keep HTTPS on both services; the API's security headers expect TLS in
  production.

## 7. Operations runbook

| Task | How |
| --- | --- |
| Health | `GET /health` (no auth) |
| Provider live/mock status | `GET /api/v1/system/providers` or dashboard panel |
| Probe all configured integrations | `python scripts/verify-integrations.py` (apps/api) |
| History retention | `INVESTIGATION_RETENTION_DAYS` (default 90; applied at API startup) |
| Shared cache across replicas | `REDIS_URL=redis://…` (falls back to in-memory) |
| Rate limits | `RATE_LIMIT_PER_MINUTE` per IP; `SERVICE_RATE_LIMIT_PER_MINUTE` for X-API-Key |
| Service keys for SIEM/CI | `python -m app.cli apikey create --name <n> --org <org>` |
| Logs | Platform logs (stdout); API logs retention purge + provider errors |

CI runs the full gate on every push: ruff + pytest (API), eslint + vitest +
next build (web), Playwright E2E against the production build, and both
Docker image builds. Do not deploy from a red branch.
