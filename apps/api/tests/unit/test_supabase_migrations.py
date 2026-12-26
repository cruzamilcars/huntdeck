"""Integridad de la cadena de migraciones de Supabase.

Dos reglas que ya costaron caro y no deben volver a romperse en un proyecto
nuevo (donde la cadena se aplica de cero, sin el historial de la BD de
produccion):

1. Toda migracion solo puede hacer ``alter table`` sobre una tabla que una
   migracion anterior (o la propia, antes) haya creado. 011 apuntaba a
   ``public.api_keys``, que no existe en el esquema Supabase (es la tabla
   del store SQLite): la cadena se rompia ahi y 012 nunca llegaba a
   aplicarse.
2. ``reserve_daily_usage`` es ``security definer`` y acepta org/user
   arbitrarios: solo service_role (el backend) puede ejecutarlo. Cualquier
   ``grant`` posterior a un rol de cliente vuelve a abrir el DoS
   cross-tenant de cuota (CWE-639 / CWE-862).
"""

from pathlib import Path
import re

_MIGRATIONS = Path(__file__).resolve().parents[4] / "supabase" / "migrations"
_RPC = "reserve_daily_usage"

# Tablas que no crea el esquema del repo (son de Supabase Auth).
_EXTERNAL_TABLES = {"auth.users"}

_CREATE_OR_ALTER = re.compile(
    r"(create\s+table(?:\s+if\s+not\s+exists)?\s+([a-z_]+\.[a-z_]+))"
    r"|(alter\s+table(?:\s+if\s+exists)?\s+([a-z_]+\.[a-z_]+))",
    re.IGNORECASE,
)


def _files() -> list[Path]:
    return sorted(_MIGRATIONS.glob("*.sql"))


def _read(name: str) -> str:
    return (_MIGRATIONS / name).read_text(encoding="utf-8")


def _sql_only(text: str) -> str:
    """Sin comentarios de linea: los comentarios citan tablas inexistentes
    a proposito (011 explica por que dejo de apuntar a public.api_keys)."""
    return re.sub(r"--[^\n]*", "", text)


def test_migration_chain_only_alters_tables_it_creates() -> None:
    created: set[str] = set()
    for path in _files():
        body = _sql_only(path.read_text(encoding="utf-8"))
        for match in _CREATE_OR_ALTER.finditer(body):
            table = (match.group(2) or match.group(4) or "").lower()
            assert table, f"no pude parsear la sentencia en {path.name}"
            if match.group(2) is not None:
                created.add(table)
                continue
            assert table in created or table in _EXTERNAL_TABLES, (
                f"{path.name} altera '{table}', que ninguna migracion crea: "
                "la cadena se rompe en un proyecto nuevo y nada posterior aplica"
            )


def test_api_keys_expiry_targets_the_real_supabase_table() -> None:
    sql = _sql_only(_read("011_api_keys_expiry.sql"))
    assert "public.user_api_keys" in sql, "011 debe alterar la tabla real"
    assert "public.api_keys" not in sql, (
        "011 apunta a public.api_keys, que no existe en el esquema Supabase "
        "(es la tabla del store SQLite) y aborta la cadena"
    )


def test_reserve_rpc_is_not_executable_by_client_roles() -> None:
    sql = _sql_only(_read("012_reserve_rpc_isolation.sql"))
    assert "revoke execute on function public." + _RPC in sql
    assert "from public, anon, authenticated" in sql
    assert "to service_role" in sql

    # Ninguna migracion posterior puede reabrirlo a un rol de cliente.
    for path in _files():
        if path.name <= "012_reserve_rpc_isolation.sql":
            continue
        body = _sql_only(path.read_text(encoding="utf-8"))
        for grant in re.finditer(
            r"grant\s+execute\s+on\s+function\s+public\." + _RPC + r"[^;]*;",
            body,
            re.IGNORECASE,
        ):
            stmt = grant.group(0).lower()
            assert "authenticated" not in stmt, f"{path.name} reabre el RPC: {stmt}"
            assert " anon" not in stmt, f"{path.name} reabre el RPC: {stmt}"
            assert not re.search(r"\bto\s+public\b", stmt), f"{path.name} reabre el RPC: {stmt}"


def test_reserve_rpc_checks_the_caller_identity() -> None:
    """Defensa en profundidad si alguien vuelve a conceder execute.

    El guard solo aplica con JWT de usuario (auth.uid() no nulo y rol distinto
    de service_role), de modo que el camino del backend nunca se bloquea.
    """
    sql = _sql_only(_read("012_reserve_rpc_isolation.sql"))
    guard = "auth.uid() is not null and coalesce(auth.role(), '') <> 'service_role'"
    assert guard in sql, "falta el guard de identidad en el cuerpo del RPC"
    assert "auth.uid() <> p_user_id" in sql, "falta la igualdad de identidad"
    assert "private.is_org_member(p_org_id)" in sql, "falta la pertenencia a la org"
    assert "security definer" in sql
