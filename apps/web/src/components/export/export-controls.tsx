"use client";

import { FileDown, FileJson, FileText, Loader2, Table } from "lucide-react";
import { memo, useState } from "react";

import {
  downloadServerExport,
  exportInvestigationCsv,
  exportInvestigationPdf,
  type ServerExportFormat,
} from "@/lib/api/exports";
import type { SessionContext } from "@/lib/api/session";
import type { InvestigationResponse } from "@/lib/api/types";

function ExportControlsBase({
  result,
  session = null,
}: {
  result: InvestigationResponse;
  session?: SessionContext | null;
}) {
  const [busy, setBusy] = useState(false);
  const [serverBusy, setServerBusy] = useState<ServerExportFormat | null>(null);
  const [serverError, setServerError] = useState<string | null>(null);

  async function onPdf() {
    setBusy(true);
    try {
      await exportInvestigationPdf(result);
    } finally {
      setBusy(false);
    }
  }

  async function onServerExport(format: ServerExportFormat) {
    setServerBusy(format);
    setServerError(null);
    try {
      await downloadServerExport(result.ioc.raw, format, session);
    } catch (err) {
      setServerError(err instanceof Error ? err.message : "Server export failed.");
    } finally {
      setServerBusy(null);
    }
  }

  return (
    <div className="mb-4">
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={onPdf}
          disabled={busy}
          className="inline-flex items-center gap-2 border border-[var(--line)] bg-black px-3 py-2 text-xs font-bold uppercase text-white disabled:opacity-40"
        >
          {busy ? <Loader2 size={16} className="animate-spin" /> : <FileDown size={16} />}
          PDF
        </button>
        <button
          type="button"
          onClick={() => exportInvestigationCsv(result)}
          title="Client-side snapshot of this report (free, no quota used)"
          className="inline-flex items-center gap-2 border border-[var(--line)] bg-black px-3 py-2 text-xs font-bold uppercase text-white"
        >
          <Table size={16} />
          CSV
        </button>
        <button
          type="button"
          onClick={() => onServerExport("txt")}
          disabled={serverBusy !== null}
          title="Fresh server report (re-runs the investigation, uses quota)"
          className="inline-flex items-center gap-2 border border-[var(--line)] bg-black px-3 py-2 text-xs font-bold uppercase text-white disabled:opacity-40"
        >
          {serverBusy === "txt" ? (
            <Loader2 size={16} className="animate-spin" />
          ) : (
            <FileText size={16} />
          )}
          TXT
        </button>
        <button
          type="button"
          onClick={() => onServerExport("stix")}
          disabled={serverBusy !== null}
          title="STIX 2.1 bundle for MISP / OpenCTI ingestion (re-runs the investigation, uses quota)"
          className="inline-flex items-center gap-2 border border-[var(--line)] bg-black px-3 py-2 text-xs font-bold uppercase text-white disabled:opacity-40"
        >
          {serverBusy === "stix" ? (
            <Loader2 size={16} className="animate-spin" />
          ) : (
            <FileJson size={16} />
          )}
          STIX
        </button>
      </div>
      {serverError ? (
        <p className="mt-2 text-xs uppercase text-[var(--danger)]">{serverError}</p>
      ) : null}
    </div>
  );
}

export const ExportControls = memo(ExportControlsBase);
