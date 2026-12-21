"use client";

import { AlertTriangle, Download, Layers, Loader2 } from "lucide-react";
import { useMemo, useState } from "react";

import {
  investigateBulk,
  MAX_BULK_IOCS,
  parseBulkInput,
  type BulkResponse,
} from "@/lib/api/investigations";
import { downloadBulkStixExport, exportBulkCsv } from "@/lib/api/exports";
import { getSessionContext, type SessionContext } from "@/lib/api/session";

const SEVERITY_COLORS: Record<string, string> = {
  critical: "text-[var(--danger)]",
  high: "text-[var(--danger)]",
  medium: "text-[var(--warning)]",
  low: "text-[var(--muted)]",
  unknown: "text-[var(--muted)]",
};

/**
 * Bulk triage panel (SOC / SOAR): paste a block of indicators from an alert
 * and investigate them in one round-trip via ``POST /investigations/bulk``.
 * Live preview shows dedup and the 25-IOC cap before anything is spent;
 * clicking a result row loads it in the single-IOC console via ``onPivot``.
 */
export function BulkPanel({
  session,
  onPivot,
}: {
  session: SessionContext | null;
  onPivot?: (ioc: string) => void;
}) {
  const [raw, setRaw] = useState("");
  const [loading, setLoading] = useState(false);
  const [bulkStixBusy, setBulkStixBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [bulk, setBulk] = useState<BulkResponse | null>(null);

  const preview = useMemo(() => parseBulkInput(raw), [raw]);
  const canSubmit = preview.iocs.length > 0 && !loading;

  async function runBulkStix() {
    setBulkStixBusy(true);
    setError(null);
    try {
      // Re-exporta el lote ya triado (los iocs del resultado, sin re-pegar).
      const iocs = bulk
        ? [
            ...bulk.results.map((r) => r.ioc.normalized),
            ...bulk.errors.map((e) => e.ioc),
          ]
        : preview.iocs;
      await downloadBulkStixExport(iocs, session);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Bulk STIX export failed.");
    } finally {
      setBulkStixBusy(false);
    }
  }

  async function runBulk() {
    setLoading(true);
    setError(null);
    try {
      setBulk(await investigateBulk(preview.iocs, session));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Bulk investigation failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="brutal-panel mb-4 p-4 md:p-6" data-testid="bulk-panel">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-xs uppercase text-[var(--muted)]">
          <Layers size={14} />
          Bulk triage
        </h2>
        <p className="text-xs uppercase text-[var(--muted)]">
          One line per IOC - max {MAX_BULK_IOCS} per run
        </p>
      </div>

      <textarea
        value={raw}
        onChange={(event) => setRaw(event.target.value)}
        rows={5}
        spellCheck={false}
        data-testid="bulk-input"
        placeholder={"1.2.3.4\nmalware.example\ndefanged[.]domain[.]com"}
        className="w-full resize-y border border-[var(--line)] bg-black p-3 font-mono text-sm uppercase text-white outline-none placeholder:normal-case placeholder:text-[var(--muted)]"
      />

      <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs uppercase text-[var(--muted)]" data-testid="bulk-preview">
          {preview.total === 0
            ? "Paste indicators to preview"
            : `${preview.total} pasted - ${preview.iocs.length} unique${
                preview.truncated ? ` - only first ${MAX_BULK_IOCS} will run` : ""
              }`}
        </p>
        <button
          type="button"
          onClick={() => void runBulk()}
          disabled={!canSubmit}
          className="flex items-center gap-2 border border-[var(--line)] bg-[var(--line)] px-4 py-2 font-black uppercase text-black disabled:border-[var(--muted-line)] disabled:bg-[var(--panel-2)] disabled:text-[var(--muted)]"
        >
          {loading ? <Loader2 size={16} className="animate-spin" /> : <Layers size={16} />}
          Triage batch
        </button>
      </div>

      {error ? (
        <div className="mt-3 flex items-start gap-3 border border-[var(--danger)] bg-black p-3 text-[var(--danger)]">
          <AlertTriangle size={16} />
          <p className="text-sm uppercase">{error}</p>
        </div>
      ) : null}

      {bulk ? (
        <div className="mt-4" data-testid="bulk-results">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs uppercase text-[var(--muted)]">
              {bulk.summary.succeeded} ok / {bulk.summary.failed} failed ({bulk.summary.unique}{" "}
              unique of {bulk.summary.requested})
            </p>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={bulkStixBusy}
                onClick={() => void runBulkStix()}
                className="flex items-center gap-2 border border-[var(--line)] px-2 py-1 text-xs font-black uppercase text-[var(--warning)] hover:bg-[var(--panel-2)] disabled:opacity-40"
              >
                {bulkStixBusy ? <Loader2 size={12} className="animate-spin" /> : <Download size={12} />}
                Export STIX
              </button>
              <button
                type="button"
                onClick={() => exportBulkCsv(bulk)}
                className="flex items-center gap-2 border border-[var(--line)] px-2 py-1 text-xs font-black uppercase text-[var(--warning)] hover:bg-[var(--panel-2)]"
              >
                <Download size={12} />
                Export CSV
              </button>
            </div>
          </div>
          <div className="divide-y divide-[var(--muted-line)] border border-[var(--line)]">
            {bulk.results.map((result) => (
              <button
                key={result.ioc.normalized}
                type="button"
                onClick={() => onPivot?.(result.ioc.normalized)}
                className="flex w-full flex-wrap items-center justify-between gap-2 bg-black px-3 py-2 text-left hover:bg-[var(--panel-2)]"
              >
                <span className="break-all font-mono text-xs uppercase text-white">
                  {result.ioc.normalized}
                </span>
                <span className="flex items-center gap-3 text-xs uppercase">
                  <span className="text-[var(--muted)]">{result.ioc.type}</span>
                  <span className={SEVERITY_COLORS[result.risk.severity] ?? "text-[var(--muted)]"}>
                    {result.risk.severity} / {result.risk.score}
                  </span>
                </span>
              </button>
            ))}
            {bulk.errors.map((err) => (
              <div
                key={`${err.ioc}-${err.status}`}
                className="flex flex-wrap items-center justify-between gap-2 bg-black px-3 py-2"
              >
                <span className="break-all font-mono text-xs uppercase text-[var(--muted)]">
                  {err.ioc}
                </span>
                <span className="flex items-center gap-3 text-xs uppercase text-[var(--danger)]">
                  <span>{err.status}</span>
                  <span>{err.detail}</span>
                </span>
              </div>
            ))}
          </div>
        </div>
      ) : null}
    </section>
  );
}
