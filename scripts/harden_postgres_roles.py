"""Harden PostgreSQL application privileges before applying SATARK migrations.

Run this with the dedicated migration/admin URL. The API itself receives only
the separate satark_runtime URL after this startup step completes.
"""
from __future__ import annotations

import os
from typing import Any

from sqlalchemy import create_engine, text


def harden_postgres_roles(database_url: str) -> dict[str, Any]:
    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        if engine.dialect.name != "postgresql":
            return {"status": "skipped", "reason": "non_postgresql"}
        with engine.begin() as connection:
            current_user = connection.execute(text("SELECT current_user")).scalar_one()
            roles = {
                row[0]: {"login": bool(row[1]), "superuser": bool(row[2]), "bypassrls": bool(row[3])}
                for row in connection.execute(text("""
                    SELECT rolname, rolcanlogin, rolsuper, rolbypassrls
                    FROM pg_roles
                    WHERE rolname IN ('satark_runtime', 'satark_backup', 'satark_rls_definer', current_user)
                """)).all()
            }
            runtime = roles.get("satark_runtime")
            backup = roles.get("satark_backup")
            rls_definer = roles.get("satark_rls_definer")
            migration = roles.get(current_user)
            if rls_definer is None:
                connection.execute(text(
                    "CREATE ROLE satark_rls_definer NOLOGIN NOSUPERUSER NOBYPASSRLS"
                ))
                rls_definer = {"login": False, "superuser": False, "bypassrls": False}
            if runtime is None or backup is None or migration is None:
                raise RuntimeError("Required PostgreSQL migration, runtime, or backup role is missing.")
            if not runtime["login"] or runtime["superuser"] or runtime["bypassrls"]:
                raise RuntimeError("satark_runtime must not be a superuser or have BYPASSRLS.")
            if not backup["login"] or not backup["bypassrls"] or backup["superuser"]:
                raise RuntimeError("satark_backup must have BYPASSRLS but must not be a superuser.")
            if rls_definer["login"] or rls_definer["superuser"] or rls_definer["bypassrls"]:
                raise RuntimeError("satark_rls_definer must not be a superuser or have BYPASSRLS.")
            if not migration["login"] or not migration["superuser"]:
                raise RuntimeError("SATARK_MIGRATION_DATABASE_URL must use the dedicated PostgreSQL admin role.")

            quote = engine.dialect.identifier_preparer.quote
            migration_role = quote(current_user)
            database_name = connection.execute(text("SELECT current_database()")).scalar_one()
            database_identifier = quote(database_name)

            # Existing releases created tables as satark_runtime. Transfer them
            # to the migration owner before removing runtime schema privileges.
            connection.execute(text(f"REASSIGN OWNED BY satark_runtime TO {migration_role}"))
            connection.execute(text("REVOKE CREATE ON SCHEMA public FROM PUBLIC"))
            connection.execute(text("REVOKE CREATE ON SCHEMA public FROM satark_runtime"))
            connection.execute(text(f"REVOKE CREATE ON DATABASE {database_identifier} FROM PUBLIC"))
            connection.execute(text("GRANT USAGE ON SCHEMA public TO satark_runtime"))
            connection.execute(text(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO satark_runtime"
            ))
            connection.execute(text(
                "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO satark_runtime"
            ))
            connection.execute(text("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO satark_runtime"))

            # SECURITY DEFINER must never run as the superuser migration owner.
            # This NOLOGIN role can read only membership rows visible under the
            # caller's transaction-local satark.user_id RLS context.
            membership_table = connection.execute(text(
                "SELECT to_regclass('public.satark_memberships')"
            )).scalar_one_or_none()
            tenant_access_function = connection.execute(text(
                "SELECT to_regprocedure('public.satark_has_tenant_access(character varying)')"
            )).scalar_one_or_none()
            if tenant_access_function is not None:
                if membership_table is None:
                    raise RuntimeError("satark_has_tenant_access exists without satark_memberships.")
                connection.execute(text("GRANT USAGE, CREATE ON SCHEMA public TO satark_rls_definer"))
                connection.execute(text(
                    "GRANT SELECT ON TABLE public.satark_memberships TO satark_rls_definer"
                ))
                connection.execute(text(
                    "ALTER FUNCTION public.satark_has_tenant_access(character varying) OWNER TO satark_rls_definer"
                ))
                connection.execute(text("REVOKE CREATE ON SCHEMA public FROM satark_rls_definer"))
                function_owner = connection.execute(text("""
                    SELECT pg_get_userbyid(proowner)
                    FROM pg_proc
                    WHERE oid = to_regprocedure('public.satark_has_tenant_access(character varying)')
                """)).scalar_one()
                if function_owner != "satark_rls_definer":
                    raise RuntimeError("Tenant access SECURITY DEFINER function has an unsafe owner.")

            # pg_dump and the backup inventory need visibility across RLS tenants.
            connection.execute(text("GRANT USAGE, CREATE ON SCHEMA public TO satark_backup"))
            connection.execute(text("GRANT SELECT ON ALL TABLES IN SCHEMA public TO satark_backup"))
            connection.execute(text(
                "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO satark_backup"
            ))
            connection.execute(text("GRANT satark_runtime TO satark_backup"))
            connection.execute(text("GRANT satark_rls_definer TO satark_backup"))
            connection.execute(text(
                f"REVOKE CREATE ON DATABASE {database_identifier} FROM satark_runtime"
            ))
            connection.execute(text(
                f"GRANT CONNECT ON DATABASE {database_identifier} TO satark_runtime"
            ))
            connection.execute(text(
                f"GRANT CONNECT, CREATE, TEMPORARY ON DATABASE {database_identifier} TO satark_backup"
            ))

            # Migrations run as the migration owner. Ensure every future object
            # receives runtime DML and backup read privileges automatically.
            connection.execute(text(
                f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO satark_runtime"
            ))
            connection.execute(text(
                f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
                "GRANT USAGE, SELECT ON SEQUENCES TO satark_runtime"
            ))
            connection.execute(text(
                f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
                "GRANT EXECUTE ON FUNCTIONS TO satark_runtime"
            ))
            connection.execute(text(
                f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
                "GRANT SELECT ON TABLES TO satark_backup"
            ))
            connection.execute(text(
                f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
                "GRANT USAGE, SELECT ON SEQUENCES TO satark_backup"
            ))

            unsafe = connection.execute(text("""
                SELECT
                    has_schema_privilege('satark_runtime', 'public', 'CREATE'),
                    has_database_privilege('satark_runtime', current_database(), 'CREATE'),
                    has_schema_privilege('satark_rls_definer', 'public', 'CREATE'),
                    (SELECT rolcanlogin FROM pg_roles WHERE rolname = 'satark_rls_definer')
            """)).one()
            if bool(unsafe[0]) or bool(unsafe[1]):
                raise RuntimeError("satark_runtime still has PostgreSQL CREATE privileges.")
            if bool(unsafe[2]) or bool(unsafe[3]):
                raise RuntimeError("satark_rls_definer must be NOLOGIN and must not have CREATE privileges.")
        return {"status": "hardened", "migration_role": current_user}
    finally:
        engine.dispose()


def main() -> int:
    database_url = os.getenv("SATARK_DATABASE_URL", "").strip()
    if not database_url:
        raise SystemExit("SATARK_DATABASE_URL must contain the migration/admin URL for role hardening.")
    result = harden_postgres_roles(database_url)
    print(f"SATARK PostgreSQL role hardening: {result['status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
