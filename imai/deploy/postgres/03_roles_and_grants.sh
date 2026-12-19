#!/usr/bin/env bash
# Creates the non-superuser, non-BYPASSRLS runtime database role `imai_app`
# and enforces least-privilege grants including append-only `audit_logs`.
# Runs automatically inside /docker-entrypoint-initdb.d/ AFTER migrations 0001..0004.
set -euo pipefail

: "${IMAI_APP_DB_USER:=imai_app}"
: "${IMAI_APP_DB_PASSWORD:?IMAI_APP_DB_PASSWORD must be set (never run API as postgres superuser)}"

psql -v ON_ERROR_STOP=1 \
  --username "${POSTGRES_USER}" \
  --dbname "${POSTGRES_DB}" \
  --set=app_user="${IMAI_APP_DB_USER}" \
  --set=app_pass="${IMAI_APP_DB_PASSWORD}" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L', :'app_user', :'app_pass')
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :'app_user')\gexec

SELECT format('ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %L', :'app_user', :'app_pass')\gexec

GRANT USAGE ON SCHEMA public TO :"app_user";

-- Least-privilege table grants across operational tables
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"app_user";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_user";

-- Strict append-only enforcement on audit_logs (Finding #2 & #3)
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_logs FROM :"app_user";
GRANT SELECT, INSERT ON TABLE public.audit_logs TO :"app_user";

-- Prevent app role from altering global permission definitions
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.permissions FROM :"app_user";
GRANT SELECT ON TABLE public.permissions TO :"app_user";

-- Ensure dedicated lookup owner role remains strictly NOLOGIN NOSUPERUSER NOBYPASSRLS
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'imai_lookup_owner') THEN
        RAISE EXCEPTION 'imai_lookup_owner missing — apply migration 0004_phase1_audit_and_definer_hardening.sql first';
    END IF;
END $$;

-- Explicit execute grants ONLY for the 4 narrow pre-auth SECURITY DEFINER lookup functions
GRANT EXECUTE ON FUNCTION public.lookup_org_descriptor(TEXT) TO :"app_user";
GRANT EXECUTE ON FUNCTION public.lookup_user_for_login(TEXT, TEXT) TO :"app_user";
GRANT EXECUTE ON FUNCTION public.lookup_session_by_refresh_hash(TEXT) TO :"app_user";
GRANT EXECUTE ON FUNCTION public.lookup_enrollment_token_by_hash(TEXT) TO :"app_user";

-- Revoke bootstrap-only helper from PUBLIC and runtime `imai_app` (ADR-017 Finding C)
REVOKE ALL ON FUNCTION public.seed_organization_roles(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.seed_organization_roles(UUID) FROM :"app_user";

-- Default privileges for future migrations run by schema owner
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_user";
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO :"app_user";
SQL

echo "Initialized non-superuser least-privilege DB role: ${IMAI_APP_DB_USER}"
