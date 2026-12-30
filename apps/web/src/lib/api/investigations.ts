import type {
  InvestigationResponse,
  ProviderStatus,
} from "@/lib/api/types";
import type { SessionContext } from "@/lib/api/session";

const API_BASE_URL = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

/**
 * POST con `Idempotency-Key` + 1 retry automatico en 502/503/504 o fallo de
 * red, SIEMPRE con la misma key: el primer intento pudo ejecutar la
 * investigacion (el error fue solo la respuesta) y el backend reproduce el
 * resultado sin re-ejecutar la fan-out OSINT ni volver a quemar cuota
 * (paridad con el patron Stripe; backend: #48/#49). Los 4xx NO reintentan:
 * un error de validacion no se arregla repitiendolo.
 */
async function postWithIdempotency(
  url: string,
  body: Record<string, unknown>,
  session: SessionContext | null
): Promise<Response> {
  const idempotencyKey = crypto.randomUUID();
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "Idempotency-Key": idempotencyKey,
  };
  if (session?.accessToken) {
    headers.Authorization = `Bearer ${session.accessToken}`;
  }
  if (session?.orgId) {
    headers["X-Org-Id"] = session.orgId;
  }

  let response: Response;
  try {
    response = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    response = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
    return response;
  }
  if (response.status === 502 || response.status === 503 || response.status === 504) {
    await new Promise((r) => setTimeout(r, 500));
    response = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  }
  return response;
}

export async function investigateIoc(
  ioc: string,
  session: SessionContext | null = null
): Promise<InvestigationResponse> {
  const response = await postWithIdempotency(
    `${API_BASE_URL}/api/v1/investigations`,
    { ioc },
    session
  );

  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.detail ?? "Investigation failed.");
  }

  return response.json();
}

/** Max IOCs per bulk round-trip (mirrors the backend ``MAX_BULK_IOCS``). */
export const MAX_BULK_IOCS = 25;

export interface BulkItemErrorItem {
  ioc: string;
  status: number;
  detail: string;
}

export interface BulkSummary {
  requested: number;
  unique: number;
  succeeded: number;
  failed: number;
}

export interface BulkResponse {
  results: InvestigationResponse[];
  errors: BulkItemErrorItem[];
  summary: BulkSummary;
}

/**
 * Splits raw pasted text (one IOC per line, or comma/semicolon/tab
 * separated) into a deduplicated list ready for the bulk endpoint.
 * Dedup is case-insensitive (domains/hashes differ only in case), keeping
 * the first-seen original casing; the backend dedups exactly, so this
 * strictly reduces quota burn without changing semantics. Entries beyond
 * ``MAX_BULK_IOCS`` are reported as truncated, never silently dropped.
 */
export function parseBulkInput(
  text: string,
  max: number = MAX_BULK_IOCS
): { iocs: string[]; total: number; truncated: boolean } {
  const seen = new Set<string>();
  const iocs: string[] = [];
  let total = 0;
  let unique = 0;
  for (const raw of text.split(/[\n,;\t]+/)) {
    const value = raw.trim();
    if (!value) {
      continue;
    }
    total += 1;
    const key = value.toLowerCase();
    if (seen.has(key)) {
      continue;
    }
    seen.add(key);
    unique += 1;
    if (iocs.length < max) {
      iocs.push(value);
    }
  }
  return { iocs, total, truncated: unique > max };
}

export async function investigateBulk(
  iocs: string[],
  session: SessionContext | null = null
): Promise<BulkResponse> {
  const response = await postWithIdempotency(
    `${API_BASE_URL}/api/v1/investigations/bulk`,
    { iocs },
    session
  );

  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.detail ?? "Bulk investigation failed.");
  }

  return response.json();
}

export interface InvestigationHistoryRow {
  raw_ioc: string;
  normalized_ioc: string;
  ioc_type: string;
  risk_score: number | null;
  severity: string | null;
  sources: string;
  used_byok: number;
  created_at: string;
}

export interface InvestigationStats {
  total: number;
  avg_risk_score: number | null;
  byok_count: number;
  by_severity: Record<string, number>;
  by_type: Record<string, number>;
  top_iocs: Array<{ ioc: string; count: number }>;
  daily: Array<{ date: string; count: number }>;
  sources_used: Array<{ source: string; count: number }>;
}

async function apiGet(
  path: string,
  session: SessionContext | null = null
): Promise<unknown> {
  const headers: Record<string, string> = {};
  if (session?.accessToken) {
    headers.Authorization = `Bearer ${session.accessToken}`;
  }
  if (session?.orgId) {
    headers["X-Org-Id"] = session.orgId;
  }

  const response = await fetch(`${API_BASE_URL}${path}`, { headers });
  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.detail ?? "Request failed.");
  }
  return response.json();
}

export interface HistoryFilters {
  q?: string;
  severity?: string;
}

export async function fetchInvestigationHistory(
  session: SessionContext | null = null,
  limit = 20,
  offset = 0,
  filters: HistoryFilters = {}
): Promise<InvestigationHistoryRow[]> {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (filters.q?.trim()) {
    params.set("q", filters.q.trim());
  }
  if (filters.severity) {
    params.set("severity", filters.severity);
  }
  const rows = await apiGet(`/api/v1/investigations/history?${params.toString()}`, session);
  return rows as InvestigationHistoryRow[];
}

export interface HistoryPage {
  rows: InvestigationHistoryRow[];
  total: number | null;
  hasNext: boolean;
}

/** Same as fetchInvestigationHistory but also surfaces pagination headers
 * (X-Total-Count / X-Has-Next) so "Next" is authoritative, not guessed
 * from a full page. Headerless responses (older backends) fall back to
 * the page-size heuristic at the call site. */
export async function fetchInvestigationHistoryPage(
  session: SessionContext | null = null,
  limit = 20,
  offset = 0,
  filters: HistoryFilters = {}
): Promise<HistoryPage> {
  const params = new URLSearchParams({
    limit: String(limit),
    offset: String(offset),
  });
  if (filters.q?.trim()) {
    params.set("q", filters.q.trim());
  }
  if (filters.severity) {
    params.set("severity", filters.severity);
  }
  const headers: Record<string, string> = {};
  if (session?.accessToken) {
    headers.Authorization = `Bearer ${session.accessToken}`;
  }
  if (session?.orgId) {
    headers["X-Org-Id"] = session.orgId;
  }
  const response = await fetch(
    `${API_BASE_URL}/api/v1/investigations/history?${params.toString()}`,
    { headers }
  );
  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.detail ?? "Request failed.");
  }
  const rows = (await response.json()) as InvestigationHistoryRow[];
  const totalRaw = response.headers.get("X-Total-Count");
  const total = totalRaw != null && /^\d+$/.test(totalRaw) ? Number(totalRaw) : null;
  const hasNextHeader = response.headers.get("X-Has-Next");
  return {
    rows,
    total,
    hasNext: hasNextHeader != null ? hasNextHeader === "true" : rows.length >= limit,
  };
}

export async function fetchInvestigationStats(
  session: SessionContext | null = null,
  days = 14
): Promise<InvestigationStats> {
  const stats = await apiGet(`/api/v1/investigations/stats?days=${days}`, session);
  return stats as InvestigationStats;
}

export interface TrendItem {
  ioc: string;
  ioc_type: string;
  count: number;
  first_seen: string;
  last_seen: string;
  latest_severity: string;
  latest_score: number | null;
  escalated: boolean;
  stale: boolean;
  revalidate_hint: string | null;
}

export interface TrendingResponse {
  window_days: number;
  generated_at: string;
  total_in_window: number;
  freshness_ttl_hours: number;
  trends: TrendItem[];
  rising_techniques: Array<{ id: string; name: string; count: number }>;
  severity_momentum: {
    recent_high_critical: number;
    previous_high_critical: number;
    delta: number;
  };
}

export async function fetchTrending(
  session: SessionContext | null = null,
  days = 7,
  limit = 10
): Promise<TrendingResponse> {
  const payload = await apiGet(
    `/api/v1/investigations/trending?days=${days}&limit=${limit}`,
    session
  );
  return payload as TrendingResponse;
}

export interface TimelinePoint {
  created_at: string;
  risk_score: number | null;
  severity: string;
}

export interface TimelineResponse {
  ioc: string;
  ioc_type: string;
  generated_at: string;
  investigations: number;
  first_seen: string | null;
  last_seen: string | null;
  freshness_ttl_hours: number;
  stale: boolean;
  revalidate_hint: string | null;
  first_severity: string | null;
  latest_severity: string | null;
  first_score: number | null;
  latest_score: number | null;
  score_delta: number | null;
  drift: "escalated" | "de-escalated" | "stable";
  points: TimelinePoint[];
}

export async function fetchTimeline(
  ioc: string,
  session: SessionContext | null = null,
  limit = 20
): Promise<TimelineResponse> {
  const payload = await apiGet(
    `/api/v1/investigations/timeline?ioc=${encodeURIComponent(ioc)}&limit=${limit}`,
    session
  );
  return payload as TimelineResponse;
}

export async function fetchSystemProviders(
  session: SessionContext | null = null
): Promise<ProviderStatus[]> {
  const providers = await apiGet("/api/v1/system/providers", session);
  return providers as ProviderStatus[];
}

export interface WatchItem {
  id: string | number;
  raw_ioc: string;
  normalized_ioc: string;
  ioc_type: string;
  note: string | null;
  created_at: string;
  last_checked_at: string | null;
  last_risk_score: number | null;
  last_severity: string | null;
  /** Verdict drift: set when the last re-check moved severity or score. */
  changed?: boolean;
  previous_severity?: string | null;
  previous_score?: number | null;
  changed_at?: string | null;
}

async function apiRequest(
  path: string,
  session: SessionContext | null,
  init: RequestInit = {}
): Promise<unknown> {
  const headers: Record<string, string> = {
    ...(init.headers as Record<string, string> | undefined),
  };
  if (session?.accessToken) {
    headers.Authorization = `Bearer ${session.accessToken}`;
  }
  if (session?.orgId) {
    headers["X-Org-Id"] = session.orgId;
  }

  const response = await fetch(`${API_BASE_URL}${path}`, { ...init, headers });
  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.detail ?? "Request failed.");
  }
  return response.json();
}

export async function fetchWatchlist(
  session: SessionContext | null = null
): Promise<WatchItem[]> {
  const rows = await apiRequest("/api/v1/watchlist", session);
  return rows as WatchItem[];
}

export async function addToWatchlist(
  ioc: string,
  session: SessionContext | null = null
): Promise<WatchItem> {
  const item = await apiRequest("/api/v1/watchlist", session, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ioc }),
  });
  return item as WatchItem;
}

export async function removeFromWatchlist(
  normalizedIoc: string,
  session: SessionContext | null = null
): Promise<void> {
  await apiRequest(
    `/api/v1/watchlist/${encodeURIComponent(normalizedIoc)}`,
    session,
    { method: "DELETE" }
  );
}

export async function recheckWatchItem(
  normalizedIoc: string,
  session: SessionContext | null = null
): Promise<InvestigationResponse> {
  // El recheck consume cuota OSINT (#41) — misma idempotencia que
  // investigateIoc/investigateBulk (#50): key + 1 retry en 502/503/504/red
  // con la MISMA key (backend scope "recheck", PR #53).
  const response = await postWithIdempotency(
    `${API_BASE_URL}/api/v1/watchlist/${encodeURIComponent(normalizedIoc)}/recheck`,
    {},
    session
  );
  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.detail ?? "Recheck failed.");
  }
  return response.json() as Promise<InvestigationResponse>;
}