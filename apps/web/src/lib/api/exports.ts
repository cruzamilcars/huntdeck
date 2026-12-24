import type { InvestigationResponse } from "@/lib/api/types";
import type { BulkResponse, WatchItem } from "@/lib/api/investigations";
import type { SessionContext } from "@/lib/api/session";

const API_BASE_URL = process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

export type ServerExportFormat = "txt" | "csv" | "stix";

/**
 * Download a fresh server-side export for an IOC.
 *
 * Unlike the client-side snapshot helpers below, this hits
 * `GET /api/v1/investigations/export`, which re-runs the investigation
 * server-side (refang + quota-tracked + persisted to history/stats) and
 * renders the SIEM/TIP-friendly formats: plain-text tactical report (txt),
 * field/value rows (csv) or a STIX 2.1 bundle (stix) ingestible by
 * MISP / OpenCTI. Each call consumes one quota unit (402 when exhausted
 * unless BYOK is configured).
 */
export async function downloadServerExport(
  ioc: string,
  format: ServerExportFormat,
  session: SessionContext | null = null
): Promise<void> {
  const headers: Record<string, string> = {};
  if (session?.accessToken) {
    headers.Authorization = `Bearer ${session.accessToken}`;
  }

  const url =
    `${API_BASE_URL}/api/v1/investigations/export` +
    `?ioc=${encodeURIComponent(ioc)}&format=${format}`;
  const response = await fetch(url, { headers });

  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.detail ?? "Server export failed.");
  }

  const blob = await response.blob();
  downloadBlob(blob, filenameFromDisposition(response.headers.get("content-disposition"), format));
}

function filenameFromDisposition(
  disposition: string | null,
  format: ServerExportFormat
): string {
  const match = disposition?.match(/filename="([^"]+)"/)?.[1];
  return match ?? `huntdeck-export.${format}`;
}

export function exportInvestigationCsv(result: InvestigationResponse): void {
  const rows = [
    ["field", "value"],
    ["ioc.raw", result.ioc.raw],
    ["ioc.normalized", result.ioc.normalized],
    ["ioc.type", result.ioc.type],
    ["risk.score", String(result.risk.score)],
    ["risk.severity", result.risk.severity],
    ["sources", result.sources.join(";")],
    ["mcp_servers_queried", result.mcp_servers_queried.join(";")],
    ["used_byok", String(result.used_byok)],
    ["mitre_attack", result.mappings.mitre_attack.map((item) => item.id).join(";")],
    ["nist", result.mappings.nist.map((item) => item.id).join(";")],
    ["iso", result.mappings.iso.map((item) => item.id).join(";")],
    ["playbooks", result.playbooks.map((p) => p.title).join(";")],
  ];
  const csv = rows.map((row) => row.map(escapeCsv).join(",")).join("\n");
  downloadBlob(csv, `ioc-${result.ioc.type}.csv`, "text/csv;charset=utf-8");
}

export async function exportInvestigationPdf(result: InvestigationResponse): Promise<void> {
  // jspdf pulls in a large dependency chain (~350KB); load it only when the
  // user actually requests a PDF export.
  const { default: jsPDF } = await import("jspdf");
  const doc = new jsPDF();
  doc.setFont("courier", "bold");
  doc.setFontSize(14);
  doc.text("HUNTDECK / IOC REPORT", 14, 18);

  doc.setFont("courier", "normal");
  doc.setFontSize(10);
  const lines = [
    `RAW: ${result.ioc.raw}`,
    `NORMALIZED: ${result.ioc.normalized}`,
    `TYPE: ${result.ioc.type}`,
    `RISK: ${result.risk.severity.toUpperCase()} / ${result.risk.score}`,
    `SOURCES: ${result.sources.join(", ")}`,
    `MITRE: ${result.mappings.mitre_attack.map((item) => item.id).join(", ")}`,
    `NIST: ${result.mappings.nist.map((item) => item.id).join(", ")}`,
    `ISO: ${result.mappings.iso.map((item) => item.id).join(", ")}`,
    `PLAYBOOKS: ${result.playbooks.map((p) => p.title).join(", ")}`,
  ];

  let y = 32;
  for (const line of lines) {
    doc.text(line.slice(0, 96), 14, y);
    y += 8;
  }

  doc.save(`ioc-${result.ioc.type}.pdf`);
}

/**
 * Neutraliza formula injection (CWE-1236, OWASP CSV Injection): las
 * hojas de calculo evaluan celdas que empiezan con `=`, `+`, `-`, `@`,
 * tab o CR aunque el CSV las lleve entre comillas (la cita es escapado
 * de formato, no de ejecucion). El prefijo apostrofo es la mitigacion
 * recomendada: el dato se conserva literal (`+14155550101` es un IOC
 * valido; `error.ioc` de un bulk puede traer `=cmd|...` crudo).
 */
const CSV_FORMULA_CHARS = "=+-@\t\r";

function csvSafe(value: string): string {
  return value.length > 0 && CSV_FORMULA_CHARS.includes(value[0]) ? `'${value}` : value;
}

function escapeCsv(value: string): string {
  return `"${csvSafe(value).replaceAll('"', '""')}"`;
}

/**
 * Export a bulk triage run to CSV, one row per IOC (ok results AND errors),
 * ready to paste into a ticket or a SIEM import. Pure formatting is in
 * ``bulkTriageRows`` so the panel can render a preview and the tests can
 * assert the exact CSV without touching the DOM.
 */
export function bulkTriageRows(bulk: BulkResponse): string[][] {
  const rows = [
    [
      "ioc",
      "ioc_type",
      "risk_score",
      "severity",
      "sources",
      "mitre",
      "used_byok",
      "status",
      "detail",
    ],
  ];
  for (const result of bulk.results) {
    rows.push([
      result.ioc.normalized,
      result.ioc.type,
      String(result.risk.score),
      result.risk.severity,
      result.sources.join(";"),
      result.mappings.mitre_attack.map((item) => item.id).join(";"),
      String(result.used_byok),
      "ok",
      "",
    ]);
  }
  for (const error of bulk.errors) {
    rows.push([
      error.ioc,
      "",
      "",
      "",
      "",
      "",
      "",
      String(error.status),
      error.detail,
    ]);
  }
  return rows;
}

/**
 * Download one merged STIX 2.1 bundle for a whole triage batch
 * (``POST /api/v1/investigations/export/bulk``). Server-side per-IOC quota
 * applies like the single export; per-item failures come back in the
 * ``X-HuntDeck-Export-Errors`` header count rather than failing the bundle.
 */
export async function downloadBulkStixExport(
  iocs: string[],
  session: SessionContext | null = null
): Promise<void> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (session?.accessToken) {
    headers.Authorization = `Bearer ${session.accessToken}`;
  }

  const response = await fetch(`${API_BASE_URL}/api/v1/investigations/export/bulk`, {
    method: "POST",
    headers,
    body: JSON.stringify({ iocs }),
  });

  if (!response.ok) {
    const detail = await response.json().catch(() => null);
    throw new Error(detail?.detail ?? "Bulk STIX export failed.");
  }

  const blob = await response.blob();
  downloadBlob(blob, filenameFromDisposition(response.headers.get("content-disposition"), "stix"));
}

/**
 * Rows for the watchlist CSV export: one row per tracked IOC with its last
 * verdict and drift state — the file the SOC drops into a ticket or a
 * spreadsheet. Pure formatting (``watchlistRows``) so tests assert exact
 * CSV without DOM; data comes from the already-fetched list (no quota).
 */
export function watchlistRows(items: WatchItem[]): string[][] {
  const rows = [
    [
      "ioc",
      "type",
      "note",
      "last_severity",
      "last_risk_score",
      "previous_severity",
      "previous_score",
      "changed",
      "changed_at",
      "last_checked_at",
      "created_at",
    ],
  ];
  for (const item of items) {
    rows.push([
      item.normalized_ioc,
      item.ioc_type,
      item.note ?? "",
      item.last_severity ?? "",
      item.last_risk_score != null ? String(item.last_risk_score) : "",
      item.previous_severity ?? "",
      item.previous_score != null ? String(item.previous_score) : "",
      item.changed ? "true" : "false",
      item.changed_at ?? "",
      item.last_checked_at ?? "",
      item.created_at,
    ]);
  }
  return rows;
}

export function exportWatchlistCsv(items: WatchItem[]): void {
  const csv = watchlistRows(items).map((row) => row.map(escapeCsv).join(",")).join("\n");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  downloadBlob(csv, `huntdeck-watchlist-${stamp}.csv`, "text/csv;charset=utf-8");
}

export function exportBulkCsv(bulk: BulkResponse): void {
  const csv = bulkTriageRows(bulk).map((row) => row.map(escapeCsv).join(",")).join("\n");
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  downloadBlob(csv, `huntdeck-bulk-triage-${stamp}.csv`, "text/csv;charset=utf-8");
}

function downloadBlob(content: string | Blob, filename: string, type?: string): void {
  const blob = content instanceof Blob ? content : new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

