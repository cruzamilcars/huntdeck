-- 011_api_keys_expiry.sql
-- Optional expiry for service API keys: verify_api_key (app layer) rejects
-- expired keys fail-closed. NULL = never expires (legacy keys).

alter table public.api_keys add column if not exists expires_at timestamptz;
