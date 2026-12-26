-- 012_reserve_rpc_isolation.sql
-- CWE-639 / CWE-862: reserva de cuota cruzada entre tenants.
--
-- reserve_daily_usage es security definer (postgres, RLS saltada) y acepta
-- p_org_id/p_user_id arbitrarios. 002/006/007 dejaron execute concedido a
-- "authenticated" (y el revoke solo cubria a "anon", no al grant por defecto
-- de PUBLIC), asi que cualquier usuario autenticado podia llamar al RPC
-- DIRECTAMENTE por PostgREST con la anon key + su JWT y pasar el org_id y el
-- user_id de otra org: quemar su cuota diaria gratis (402 permanente ->
-- DoS cross-tenant) o crear/inflar filas de daily_usage bajo orgs ajenas.
--
-- El backend (SupabaseStore.reserve_usage) es el unico caller legitimio y ya
-- habla con service_role key, validando antes la identidad del caller (JWT
-- verificado localmente, org solo desde el claim firmado, ver #37). La web y
-- la API nunca invocan este RPC: lo hacen a traves del API.
--
-- Control primario: el RPC deja de ser ejecutable por PUBLIC/anon/
-- authenticated -> solo service_role (el backend) puede reservar.
-- Defensa en profundidad: si alguien re-concede execute a un rol de usuario,
-- el guard del cuerpo exige auth.uid() = p_user_id y pertenencia a la org.
-- El guard solo aplica cuando hay JWT de usuario (auth.uid() no nulo y rol
-- != service_role), de modo que el camino del backend (service_role, sin sub
-- propio) NUNCA puede quedar bloqueado.
--
-- El cuerpo es IDENTICO al de 007_reserve_rpc_final.sql salvo por ese guard:
-- misma semantica (cuota gratis primero, luego BYOK, si no agotada; reasons
-- platform_quota / byok / quota_exhausted) y mismas variables v_free/v_byok
-- (006 ya tuvo que corregir la ambiguedad columna/variable que reintroducir
-- un set sobre la columna vuelve a romper en runtime).

create or replace function public.reserve_daily_usage(
  p_org_id uuid,
  p_user_id uuid,
  p_usage_date date,
  p_daily_free_quota integer,
  p_byok_providers text[]
)
returns table (
  allowed boolean,
  used_byok boolean,
  free_queries_used integer,
  byok_queries_used integer,
  reason text
)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_free integer;
  v_byok integer;
begin
  if p_org_id is null or p_user_id is null then
    raise exception 'org_id and user_id are required';
  end if;

  -- Aislamiento por identidad (defensa en profundidad): solo un caller con
  -- JWT de usuario que SEA ese usuario y MIEMBRO de esa org puede reservar
  -- en su nombre. Sin JWT (service_role del backend) o con rol service_role
  -- no se evalua: ahi la identidad ya la resolvio el backend.
  if auth.uid() is not null and coalesce(auth.role(), '') <> 'service_role' then
    if auth.uid() <> p_user_id or not private.is_org_member(p_org_id) then
      return query
        select false, false, 0, 0, 'caller cannot reserve for this org and user'::text;
      return;
    end if;
  end if;

  select du.free_queries_used, du.byok_queries_used
    into v_free, v_byok
  from public.daily_usage du
  where du.org_id = p_org_id and du.user_id = p_user_id and du.usage_date = p_usage_date
  for update;

  if v_free is null then
    insert into public.daily_usage (org_id, user_id, usage_date, free_queries_used, byok_queries_used)
    values (p_org_id, p_user_id, p_usage_date, 0, 0);
    v_free := 0;
    v_byok := 0;
  end if;

  if v_free < p_daily_free_quota then
    v_free := v_free + 1;
    update public.daily_usage
      set free_queries_used = v_free, updated_at = now()
      where org_id = p_org_id and user_id = p_user_id and usage_date = p_usage_date;
    return query
      select true, false, v_free, v_byok, 'platform_quota'::text;
  elsif p_byok_providers is not null and cardinality(p_byok_providers) > 0 then
    v_byok := v_byok + 1;
    update public.daily_usage
      set byok_queries_used = v_byok, updated_at = now()
      where org_id = p_org_id and user_id = p_user_id and usage_date = p_usage_date;
    return query
      select true, true, v_free, v_byok, 'byok'::text;
  else
    return query
      select false, false, v_free, v_byok, 'quota_exhausted'::text;
  end if;
end;
$$;

revoke execute on function public.reserve_daily_usage(uuid, uuid, date, integer, text[])
  from public, anon, authenticated;
grant execute on function public.reserve_daily_usage(uuid, uuid, date, integer, text[])
  to service_role;
