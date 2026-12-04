-- 010_watchlist_drift.sql
-- Verdict-drift tracking for watchlist items: when a re-check moves the
-- severity or risk score of a watched IOC, keep the previous values and a
-- timestamp so the SOC can see "this watched domain turned" without
-- opening each item.
-- Same semantics the SQLite store implements in
-- app/infrastructure/store.py (touch_watch_item).

alter table public.watchlist add column if not exists previous_severity text;
alter table public.watchlist add column if not exists previous_score integer;
alter table public.watchlist add column if not exists changed_at timestamptz;
