# Export formats → SIEM / TIP ingestion guide

The console renders PDF/CSV snapshots client-side, but automation
(SIEM lookups, SOAR playbooks, TIP sync) should use the **server-side
export endpoint**, which re-runs the investigation (refang + quota-tracked
+ persisted to history/stats) and renders machine-friendly formats:

```text
GET /api/v1/investigations/export?ioc=<ioc>&format=<txt|csv|stix>
```

## Formats

| `format` | Media type | Filename | Use it for |
| --- | --- | --- | --- |
| `txt` (default) | `text/plain; charset=utf-8` | `huntdeck-<ioc>-<type>.txt` | Human-readable tactical report; paste into tickets, attach to cases |
| `csv` | `text/csv; charset=utf-8` | `huntdeck-<ioc>-<type>.csv` | `field,value` rows → Splunk lookup tables, Elastic/CSV imports, spreadsheets |
| `stix` | `application/stix+json; charset=utf-8` | `huntdeck-<ioc>-<type>.stix` | STIX 2.1 `bundle` (`identity` + `indicator` + `attack-pattern` + `indicates` relationships) → MISP / OpenCTI |

The STIX bundle carries no deprecated `x-misp-*` custom properties;
HuntDeck metadata travels in `description` fields and the indicator
`pattern` uses core STIX 2.1 SCOs (`ipv4-addr`, `domain-name`, `url`,
`file` hashes, `email-addr`), with OpenCTI
`cryptocurrency-wallet` / `cryptocurrency-transaction` extensions for
on-chain IOCs and a `user-account` fallback for phone/social/ENS.

## Auth

- **Local dev:** anonymous dev mode — no headers needed.
- **Supabase deployments:** `Authorization: Bearer <jwt>`.
- **SIEM/CI without Supabase:** service API key as `X-API-Key` (or Bearer),
  created via CLI — `python -m app.cli apikey create --name ci-bot --org dev-org`
  (plaintext printed once; only the SHA-256 hash is stored). Scope it with
  `X-Org-Id` when the key is bound to a non-default org.

## curl

```bash
API=http://localhost:8000
KEY=ci-bot-plaintext-key   # or: JWT=... ; replace -H "X-API-Key" with -H "Authorization: Bearer $JWT"

# Plain-text tactical report (default format)
curl -s "$API/api/v1/investigations/export?ioc=8.8.8.8" \
  -H "X-API-Key: $KEY" -o report.txt

# CSV field/value rows (note: & must be quoted/escaped in shells)
curl -s "$API/api/v1/investigations/export?ioc=evil[.]com&format=csv" \
  -H "X-API-Key: $KEY" -o ioc.csv

# STIX 2.1 bundle for TIP ingestion (refang happens server-side: hxxp/[.] accepted)
curl -s "$API/api/v1/investigations/export?ioc=hxxp%3A%2F%2Fevil.com%2Fpayload&format=stix" \
  -H "X-API-Key: $KEY" -o bundle.stix
```

Quota note: **every export call runs a full investigation and consumes one
quota unit** — `402 Daily free quota exhausted` when the free pool is empty
unless BYOK providers are supplied (`X-BYOK-Providers` header) **and the
caller has a live BYOK key registered for each declared provider** (the
header alone never unlocks the cap; unregistered or unknown names are
ignored). Malformed IOCs are rejected with `422` without consuming quota.

## SIEM recipes

**Splunk** — load the CSV as a lookup and join on IOC value:

```bash
# 1. Export, 2. upload ioc.csv via Settings → Lookups → Lookup table files,
# 3. search: | inputlookup huntdeck_iocs.csv | search ioc.normalized="<ip>"
```

The `field,value` layout (`ioc.normalized`, `risk.severity`,
`mitre_attack`, …) maps 1:1 to lookup columns.

**Elastic** — index the CSV with Filebeat/`csv` processor or convert to
JSON; the `mitre_attack` column (`Txxxx` IDs) joins cleanly with the
Elastic Security MITRE ATT&CK matrix views.

**Microsoft Sentinel** — upload the CSV as a Watchlist (`ioc.normalized`
as key) or POST the STIX objects to the Threat Intelligence Upload API;
`valid_from`, `labels` (`malicious-activity`/`suspicious`) and `confidence`
(score 0–100) are populated on the indicator.

## TIP recipes

**MISP** — import the bundle with the PyMISP STIX parser, or POST the
indicator attributes to your event:

```bash
# Bundle import (misp-stix / PyMISP parses standard STIX 2.1 bundles)
python -c "
from pymisp import PyMISP
misp = PyMISP('$MISP_URL', '$MISP_API_KEY', ssl=False)
misp.add_event(...)  # then attach attributes, or feed bundle.stix to misp-stix
"
```

**OpenCTI** — ingest via the client `import_from_stix2` helper or drop
`bundle.stix` into a TAXII/connector feed; `attack-pattern` objects with
`external_references.source_name: mitre-attack` link automatically to the
ATT&CK matrix, and `indicates` relationships wire indicator → technique.

## Anti-obsolescence notes

- Formats, media types and field names are covered by hermetic integration
  tests (`apps/api/tests/integration/test_investigations_export*.py`) — a
  breaking change fails CI before it reaches your pipeline.
- STIX output targets **STIX 2.1** (OASIS standard), the long-term-stable
  interchange version both MISP and OpenCTI ingest; no custom properties
  that TIP upgrades could reject.
- Filenames are sanitized server-side (`[^A-Za-z0-9._-]` → `_`) and served
  with `Content-Disposition: attachment`, so scheduled `curl -o` jobs never
  write path-traversal filenames.
