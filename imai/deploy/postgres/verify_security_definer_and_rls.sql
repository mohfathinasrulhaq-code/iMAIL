-- ============================================================================
-- iMAI Phase 1 Verification Script: verify_security_definer_and_rls.sql
-- Purpose (ADR-017 Finding C):
--   Run on a live PostgreSQL 16 host AFTER 0001..0004 + 03_roles_and_grants.sh
--   to inspect function ownership, SECURITY DEFINER flags, search_path,
--   EXECUTE privileges, role attributes, RLS policies, and cross-org isolation.
--
-- Usage:
--   psql -v ON_ERROR_STOP=1 -U postgres -d imai -f deploy/postgres/verify_security_definer_and_rls.sql
-- ============================================================================

\echo '=== 1. Function Owner, prosecdef, proconfig (search_path), and ACL ==='
SELECT
    n.nspname                                 AS schema_name,
    p.proname                                 AS function_name,
    pg_catalog.pg_get_function_identity_arguments(p.oid) AS args,
    pg_catalog.pg_get_userbyid(p.proowner)    AS owner_role,
    p.prosecdef                               AS is_security_definer,
    p.proconfig                               AS func_config,
    p.proacl                                  AS execute_acl
FROM pg_catalog.pg_proc p
JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
  AND (p.prosecdef OR p.proname IN (
      'lookup_org_descriptor',
      'lookup_user_for_login',
      'lookup_session_by_refresh_hash',
      'lookup_enrollment_token_by_hash',
      'seed_organization_roles'
  ))
ORDER BY p.proname;

\echo '=== 2. Role Attributes (imai_app & imai_lookup_owner MUST be non-super, NOBYPASSRLS) ==='
SELECT
    rolname,
    rolcanlogin,
    rolsuper,
    rolcreatedb,
    rolcreaterole,
    rolbypassrls,
    rolinherit
FROM pg_catalog.pg_roles
WHERE rolname IN ('imai_app', 'imai_lookup_owner')
ORDER BY rolname;

\echo '=== 3. Least-Privilege Assertion Checks ==='
SELECT
    has_table_privilege('imai_app', 'public.audit_logs', 'SELECT')   AS app_audit_select,
    has_table_privilege('imai_app', 'public.audit_logs', 'INSERT')   AS app_audit_insert,
    has_table_privilege('imai_app', 'public.audit_logs', 'UPDATE')   AS app_audit_update_MUST_BE_FALSE,
    has_table_privilege('imai_app', 'public.audit_logs', 'DELETE')   AS app_audit_delete_MUST_BE_FALSE,
    has_table_privilege('imai_app', 'public.audit_logs', 'TRUNCATE') AS app_audit_trunc_MUST_BE_FALSE,
    has_function_privilege('imai_app', 'public.seed_organization_roles(uuid)', 'EXECUTE') AS app_seed_exec_MUST_BE_FALSE,
    has_function_privilege('imai_app', 'public.lookup_user_for_login(text,text)', 'EXECUTE') AS app_lookup_login_exec;

\echo '=== 4. RLS & FORCE RLS Status on Pre-Auth Tables + audit_logs ==='
SELECT
    c.relname      AS table_name,
    c.relrowsecurity      AS rls_enabled,
    c.relforcerowsecurity AS rls_forced
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname IN ('organizations', 'users', 'sessions', 'devices', 'enrollment_tokens', 'audit_logs')
ORDER BY c.relname;

\echo '=== 5. Active RLS Policies on Pre-Auth Tables + audit_logs ==='
SELECT
    tablename,
    policyname,
    cmd,
    roles,
    qual,
    with_check
FROM pg_catalog.pg_policies
WHERE schemaname = 'public'
  AND tablename IN ('users', 'sessions', 'devices', 'enrollment_tokens', 'audit_logs')
ORDER BY tablename, policyname;

\echo '=== 6. Cross-Organization Isolation Smoke Test as imai_app (rolled back) ==='
BEGIN;
INSERT INTO public.organizations (id, slug, name) VALUES
    ('11111111-1111-1111-1111-111111111111', 'verify-org-a', 'Verify Org A'),
    ('22222222-2222-2222-2222-222222222222', 'verify-org-b', 'Verify Org B')
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.users (id, organization_id, username, password_hash, status) VALUES
    ('aaaa1111-1111-1111-1111-111111111111', '11111111-1111-1111-1111-111111111111', 'user_a', '$argon2id$dummy', 'active'),
    ('bbbb2222-2222-2222-2222-222222222222', '22222222-2222-2222-2222-222222222222', 'user_b', '$argon2id$dummy', 'active')
ON CONFLICT (id) DO NOTHING;

SET LOCAL ROLE imai_app;
SELECT set_config('imai.org_id', '11111111-1111-1111-1111-111111111111', true);

DO $$
DECLARE
    v_cross_org_count INTEGER;
    v_unset_count     INTEGER;
BEGIN
    SELECT count(*) INTO v_cross_org_count
    FROM public.users
    WHERE organization_id = '22222222-2222-2222-2222-222222222222';
    IF v_cross_org_count <> 0 THEN
        RAISE EXCEPTION 'RLS FAILURE: imai_app saw % rows from org B while scoped to org A', v_cross_org_count;
    END IF;

    PERFORM set_config('imai.org_id', '', true);
    SELECT count(*) INTO v_unset_count FROM public.users;
    IF v_unset_count <> 0 THEN
        RAISE EXCEPTION 'RLS FAILURE: imai_app saw % rows with empty imai.org_id', v_unset_count;
    END IF;

    RAISE NOTICE 'RLS_CROSS_ORG_ISOLATION_OK (0 cross-org rows, 0 unset-org rows)';
END $$;
ROLLBACK;
