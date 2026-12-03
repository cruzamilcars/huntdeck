"use client";

import { AlertTriangle, Flame, Loader2, RefreshCcw } from "lucide-react";
import { useEffect, useState } from "react";

import { ModulePanel } from "@/components/results/module-panel";
import {
  fetchTrending,
  type TrendingResponse,
} from "@/lib/api/investigations";
import { getSessionContext, type SessionContext } from "@/lib/api/session";

const SEVERITY_CLASS: Record<string, string> = {
  critical: "text-[var(--danger)] border-[var(--danger)]",
  high: "text-[var(--danger)] border-[var(--danger)]",
  medium: "text-[var(--warning)] border-[var(--warning)]",
  low: "text-[var(--accent)] border-[var(--accent)]",
};

export function TrendsPanel() {
  const [payload, setPayload] = useState<TrendingResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [session, setSession] = useState<SessionContext | null>(null);

  useEffect(() => {
    getSessionContext().then(setSession);
  }, []);

  useEffect(() => {
    if (!session) {
      return;
    }
    let cancelled = false;
    fetchTrending(session, 7, 10)
      .then((data) => {
        if (!cancelled) {
          setPayload(data);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load trends.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [session]);

  if (error) {
    return (
      <div className="flex items-start gap-3 border border-[var(--danger)] bg-black p-4 text-[var(--danger)]">
        <AlertTriangle size={20} />
        <p className="text-sm uppercase">{error}</p>
      </div>
    );
  }

  if (!payload) {
    return (
      <div className="muted-panel grid min-h-[120px] place-items-center p-6">
        <Loader2 className="animate-spin text-[var(--muted)]" size={24} />
      </div>
    );
  }

  const { delta } = payload.severity_momentum;
  const momentumLabel =
    delta > 0 ? `+${delta} vs previous window` : `${delta} vs previous window`;

  return (
    <ModulePanel
      title="Threat trends"
      meta={`${payload.total_in_window} in window · TTL ${payload.freshness_ttl_hours}h`}
    >
      <div className="mb-3 flex items-center gap-2 border border-[var(--muted-line)] bg-black px-3 py-2 text-xs uppercase">
        <Flame size={14} className="text-[var(--warning)]" />
        <span className="text-[var(--muted)]">High/critical momentum</span>
        <span className="font-black text-[var(--warning)]">{momentumLabel}</span>
      </div>

      {payload.trends.length === 0 ? (
        <p className="p-4 text-xs uppercase text-[var(--muted)]">
          No investigations in the last {payload.window_days} days — trends appear after
          the first investigation.
        </p>
      ) : (
        <ul className="space-y-2">
          {payload.trends.map((item) => (
            <li
              key={item.ioc}
              className="flex flex-col gap-1 border border-[var(--muted-line)] px-3 py-2"
            >
              <div className="flex items-center justify-between gap-3">
                <span className="min-w-0 flex-1 truncate text-xs font-bold uppercase">
                  {item.ioc}
                </span>
                <span className="hidden shrink-0 border border-[var(--muted-line)] px-2 py-0.5 text-[10px] uppercase text-[var(--muted)] sm:inline">
                  {item.ioc_type}
                </span>
                <span
                  className={`shrink-0 border px-2 py-0.5 text-[10px] font-black uppercase ${
                    SEVERITY_CLASS[item.latest_severity] ??
                    "border-[var(--muted-line)] text-[var(--muted)]"
                  }`}
                >
                  {item.latest_severity} {item.count}×
                </span>
                {item.escalated && (
                  <span className="shrink-0 border border-[var(--danger)] bg-[var(--danger)] px-2 py-0.5 text-[10px] font-black uppercase text-black">
                    Escalated
                  </span>
                )}
                {item.stale && (
                  <span
                    className="flex shrink-0 items-center gap-1 border border-[var(--warning)] px-2 py-0.5 text-[10px] font-black uppercase text-[var(--warning)]"
                    title={item.revalidate_hint ?? "Verdict is stale."}
                  >
                    <RefreshCcw size={11} /> Revalidate
                  </span>
                )}
              </div>
              <div className="flex items-center justify-between gap-3 text-[10px] uppercase text-[var(--muted)]">
                <span>
                  last seen {String(item.last_seen).slice(0, 16).replace("T", " ")}
                </span>
                {item.stale && item.revalidate_hint && (
                  <span className="text-[var(--warning)]">{item.revalidate_hint}</span>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}

      {payload.rising_techniques.length > 0 && (
        <div className="mt-3">
          <p className="mb-2 text-[10px] uppercase text-[var(--muted)]">
            Rising MITRE techniques
          </p>
          <ul className="flex flex-wrap gap-2">
            {payload.rising_techniques.map((technique) => (
              <li
                key={technique.id}
                title={technique.name}
                className="border border-[var(--muted-line)] px-2 py-1 text-[10px] uppercase"
              >
                <span className="font-black text-[var(--warning)]">{technique.id}</span>{" "}
                <span className="text-[var(--muted)]">{technique.count}×</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </ModulePanel>
  );
}
