"use client";

import { AlertTriangle, Flame, History, Loader2, RefreshCcw } from "lucide-react";
import { useEffect, useState } from "react";

import { ModulePanel } from "@/components/results/module-panel";
import {
  fetchTimeline,
  fetchTrending,
  type TimelineResponse,
  type TrendingResponse,
} from "@/lib/api/investigations";
import { getSessionContext, type SessionContext } from "@/lib/api/session";

const SEVERITY_CLASS: Record<string, string> = {
  critical: "text-[var(--danger)] border-[var(--danger)]",
  high: "text-[var(--danger)] border-[var(--danger)]",
  medium: "text-[var(--warning)] border-[var(--warning)]",
  low: "text-[var(--accent)] border-[var(--accent)]",
};

const DRIFT_CLASS: Record<string, string> = {
  escalated: "border-[var(--danger)] bg-[var(--danger)] text-black",
  "de-escalated": "border-[var(--accent)] text-[var(--accent)]",
  stable: "border-[var(--muted-line)] text-[var(--muted)]",
};

function TimelineStrip({
  timeline,
  loading,
  error,
}: {
  timeline: TimelineResponse | null;
  loading: boolean;
  error: string | null;
}) {
  if (loading) {
    return (
      <div className="flex items-center gap-2 px-1 py-2 text-[10px] uppercase text-[var(--muted)]">
        <Loader2 className="animate-spin" size={12} /> Loading verdict history…
      </div>
    );
  }
  if (error) {
    return (
      <p className="px-1 py-2 text-[10px] uppercase text-[var(--danger)]">{error}</p>
    );
  }
  if (!timeline || timeline.points.length === 0) {
    return (
      <p className="px-1 py-2 text-[10px] uppercase text-[var(--muted)]">
        No verdict history for this IOC yet.
      </p>
    );
  }
  return (
    <div className="mt-1 border-t border-[var(--muted-line)] pt-2">
      <div className="mb-2 flex flex-wrap items-center gap-2 text-[10px] uppercase">
        <span className="flex items-center gap-1 text-[var(--muted)]">
          <History size={11} /> {timeline.investigations} verdicts
        </span>
        <span
          className={`border px-2 py-0.5 font-black ${DRIFT_CLASS[timeline.drift] ?? DRIFT_CLASS.stable}`}
        >
          {timeline.drift}
          {timeline.score_delta !== null && timeline.score_delta !== 0
            ? ` ${timeline.score_delta > 0 ? "+" : ""}${timeline.score_delta}`
            : ""}
        </span>
        <span className="text-[var(--muted)]">
          {timeline.first_severity} → {timeline.latest_severity}
        </span>
        {timeline.stale && timeline.revalidate_hint && (
          <span className="text-[var(--warning)]">{timeline.revalidate_hint}</span>
        )}
      </div>
      <ol className="flex flex-wrap items-center gap-1">
        {timeline.points.map((point) => (
          <li
            key={point.created_at}
            title={`${point.created_at} — ${point.severity} / ${point.risk_score ?? "?"}`}
            className={`border px-2 py-1 text-[10px] font-black uppercase ${SEVERITY_CLASS[point.severity] ?? "border-[var(--muted-line)] text-[var(--muted)]"}`}
          >
            {point.risk_score ?? "?"}
          </li>
        ))}
      </ol>
    </div>
  );
}

export function TrendsPanel() {
  const [payload, setPayload] = useState<TrendingResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [session, setSession] = useState<SessionContext | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [timelines, setTimelines] = useState<Record<string, TimelineResponse>>({});
  const [timelineLoading, setTimelineLoading] = useState<string | null>(null);
  const [timelineError, setTimelineError] = useState<Record<string, string>>({});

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

  function toggleTimeline(ioc: string) {
    if (expanded === ioc) {
      setExpanded(null);
      return;
    }
    setExpanded(ioc);
    if (timelines[ioc] || timelineLoading === ioc) {
      return;
    }
    setTimelineLoading(ioc);
    fetchTimeline(ioc, session, 20)
      .then((data) => {
        setTimelines((prev) => ({ ...prev, [ioc]: data }));
        setTimelineError((prev) => {
          const next = { ...prev };
          delete next[ioc];
          return next;
        });
      })
      .catch((err) => {
        setTimelineError((prev) => ({
          ...prev,
          [ioc]: err instanceof Error ? err.message : "Failed to load timeline.",
        }));
      })
      .finally(() => {
        setTimelineLoading((current) => (current === ioc ? null : current));
      });
  }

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
          {payload.trends.map((item) => {
            const isOpen = expanded === item.ioc;
            return (
              <li
                key={item.ioc}
                className="flex flex-col gap-1 border border-[var(--muted-line)] px-3 py-2"
              >
                <button
                  type="button"
                  onClick={() => toggleTimeline(item.ioc)}
                  aria-expanded={isOpen}
                  title="Toggle verdict timeline"
                  className="flex w-full cursor-pointer items-center justify-between gap-3 text-left"
                >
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
                </button>
                <div className="flex items-center justify-between gap-3 text-[10px] uppercase text-[var(--muted)]">
                  <span>
                    last seen {String(item.last_seen).slice(0, 16).replace("T", " ")}
                  </span>
                  {item.stale && item.revalidate_hint ? (
                    <span className="text-[var(--warning)]">{item.revalidate_hint}</span>
                  ) : (
                    <span className="flex items-center gap-1">
                      <History size={11} /> {isOpen ? "hide timeline" : "show timeline"}
                    </span>
                  )}
                </div>
                {isOpen && (
                  <TimelineStrip
                    timeline={timelines[item.ioc] ?? null}
                    loading={timelineLoading === item.ioc}
                    error={timelineError[item.ioc] ?? null}
                  />
                )}
              </li>
            );
          })}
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
