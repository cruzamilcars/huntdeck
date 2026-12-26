-- 013_service_api_keys.sql
-- Service API keys para el store Supabase (X-API-Key / Bearer de servicio).
--
-- Hueco que cierra: la tabla de claves de servicio vivia SOLO en el store
-- SQLite local (apps/api/app/infrastructure/store.py, tabla api_keys) y
-- SupabaseStore no implementaba verify_api_key -> con SUPABASE_URL activo,
-- get_quota_store() devolvia un store sin ese metodo y cada request con
-- X-API-Key (REST) o Bearer de servicio (MCP) fallaba con AttributeError:
-- 500 en el unico modo de produccion (#44).
--
-- Diseno:
-- * id bigint (no uuid): la interfaz del app layer es create_api_key() ->
--   int y el CLI imprime/revokea por entero, igual que SQLite.
-- * org_id con FK a organizations: el binding de la org ES la autorizacion
--   (CWE-639, #37/#43); con ON DELETE CASCADE una org borrada deja sus
--   claves invalidas en vez de colgar.
-- * key_hash unico: solo viaja el SHA-256 con prefijo (hash_api_key), nunca
--   el plaintext.
-- * RLS habilitada SIN policies: solo service_role (bypass de RLS) toca la
--   tabla; anon/authenticated ni la ven. Ningun grant posterior a roles de
--   cliente (mismo criterio que 012 para reserve_daily_usage).
-- * org/user identifiers deben ser UUIDs en Supabase (docstring de
--   SupabaseStore): el CLI --org acepta cualquier string en SQLite, pero en
--   modo Supabase debe ser un UUID existente.

create table if not exists public.service_api_keys (
  id bigint generated always as identity primary key,
  name text not null,
  key_hash text not null unique,
  org_id uuid not null references public.organizations(id) on delete cascade,
  created_at timestamptz not null default now(),
  last_used_at timestamptz,
  enabled boolean not null default true,
  expires_at timestamptz
);

alter table public.service_api_keys enable row level security;
