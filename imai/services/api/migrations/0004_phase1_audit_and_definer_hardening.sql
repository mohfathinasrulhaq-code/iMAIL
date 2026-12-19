-- ============================================================================
-- iMAI Phase 1 Additional Security Hardening: 0004_phase1_audit_and_definer_hardening.sql
-- Additive migration ONLY — does NOT modify 0001, 0002, or 0003.
-- Reference: ADR-017 (Findings B & C)
--
-- Changes:
--   1. Add `audit_logs.hash_version` (default 1 for legacy rows; Go writes 2).
--   2. Create dedicated non-superuser, NOBYPASSRLS, NOLOGIN owner role
--      `imai_lookup_owner` for the 4 pre-auth SECURITY DEFINER lookup functions.
--   3. Grant column-level minimal SELECT privileges and narrow FOR SELECT RLS
--      policies ONLY on users, sessions, devices, enrollment_tokens so
--      `imai_lookup_owner` operates under FORCE RLS without SUPERUSER/BYPASSRLS.
--   4. Harden all 4 lookup functions to `SET search_path = pg_catalog` with
--      full schema qualification and transfer ownership to `imai_lookup_owner`.
--   5. Revoke EXECUTE on `seed_organization_roles(UUID)` from PUBLIC & imai_app.
-- ============================================================================

-- 1. Audit hash format version tracking (legacy rows stay 1; new canonical rows write 2)
ALTER TABLE public.audit_logs
    ADD COLUMN IF NOT EXISTS hash_version SMALLINT NOT NULL DEFAULT 1;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint
        WHERE conname = 'chk_audit_logs_hash_version'
          AND conrelid = 'public.audit_logs'::regclass
    ) THEN
        ALTER TABLE public.audit_logs
            ADD CONSTRAINT chk_audit_logs_hash_version CHECK (hash_version IN (1, 2));
    END IF;
END $$;

-- 2. Dedicated NOLOGIN, NOSUPERUSER, NOBYPASSRLS owner for pre-auth lookup functions
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'imai_lookup_owner') THEN
        CREATE ROLE imai_lookup_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
    ELSE
        ALTER ROLE imai_lookup_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
    END IF;
END $$;

-- Start from clean minimal schema privilege
GRANT USAGE ON SCHEMA public TO imai_lookup_owner;

-- Column-level minimal SELECT grants (strictly what the 4 lookup functions read)
REVOKE ALL ON TABLE public.organizations, public.users, public.sessions, public.devices, public.enrollment_tokens FROM imai_lookup_owner;

GRANT SELECT (id, name, slug, status) ON TABLE public.organizations TO imai_lookup_owner;
GRANT SELECT (id, organization_id, username, password_hash, status, mfa_enabled, must_change_password, failed_login_attempts, locked_until)
    ON TABLE public.users TO imai_lookup_owner;
GRANT SELECT (id, organization_id, user_id, device_id, token_family_id, refresh_token_hash, mfa_verified_at, revoked_at, expires_at)
    ON TABLE public.sessions TO imai_lookup_owner;
GRANT SELECT (id, organization_id, status)
    ON TABLE public.devices TO imai_lookup_owner;
GRANT SELECT (id, organization_id, intended_employee_id, token_hash, expires_at, consumed_at, revoked_at)
    ON TABLE public.enrollment_tokens TO imai_lookup_owner;

-- Explicit narrow SELECT-only RLS policies for `imai_lookup_owner` on the 4 RLS tables
-- required pre-auth (`organizations` has no RLS enabled in 0001).
-- Because `imai_lookup_owner` is NOLOGIN and has NO insert/update/delete grants and NO
-- policies on any of the other 38 RLS tables, blast radius is strictly bounded.
DROP POLICY IF EXISTS users_preauth_lookup_select ON public.users;
CREATE POLICY users_preauth_lookup_select ON public.users
    FOR SELECT TO imai_lookup_owner USING (true);

DROP POLICY IF EXISTS sessions_preauth_lookup_select ON public.sessions;
CREATE POLICY sessions_preauth_lookup_select ON public.sessions
    FOR SELECT TO imai_lookup_owner USING (true);

DROP POLICY IF EXISTS devices_preauth_lookup_select ON public.devices;
CREATE POLICY devices_preauth_lookup_select ON public.devices
    FOR SELECT TO imai_lookup_owner USING (true);

DROP POLICY IF EXISTS enrollment_tokens_preauth_lookup_select ON public.enrollment_tokens;
CREATE POLICY enrollment_tokens_preauth_lookup_select ON public.enrollment_tokens
    FOR SELECT TO imai_lookup_owner USING (true);

-- 3. Tighten search_path to `pg_catalog` only + full schema qualification
CREATE OR REPLACE FUNCTION public.lookup_org_descriptor(p_org_slug TEXT)
RETURNS TABLE (org_id UUID, org_name VARCHAR(180))
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT o.id, o.name
    FROM public.organizations o
    WHERE o.slug = p_org_slug AND o.status = 'active'
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION public.lookup_user_for_login(p_org_slug TEXT, p_username TEXT)
RETURNS TABLE (
    org_id UUID,
    user_id UUID,
    password_hash TEXT,
    status VARCHAR(24),
    mfa_enabled BOOLEAN,
    must_change_password BOOLEAN,
    failed_login_attempts INTEGER,
    locked_until TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT o.id, u.id, u.password_hash, u.status, u.mfa_enabled,
           u.must_change_password, u.failed_login_attempts, u.locked_until
    FROM public.organizations o
    JOIN public.users u ON u.organization_id = o.id
    WHERE o.slug = p_org_slug
      AND o.status = 'active'
      AND pg_catalog.lower(u.username) = pg_catalog.lower(p_username)
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION public.lookup_session_by_refresh_hash(p_hash TEXT)
RETURNS TABLE (
    session_id UUID,
    org_id UUID,
    user_id UUID,
    device_id UUID,
    token_family_id UUID,
    mfa_verified_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    user_status VARCHAR(24),
    device_status VARCHAR(24)
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT s.id, s.organization_id, s.user_id, s.device_id, s.token_family_id,
           s.mfa_verified_at, s.revoked_at, s.expires_at, u.status, d.status
    FROM public.sessions s
    JOIN public.users u ON u.organization_id = s.organization_id AND u.id = s.user_id
    LEFT JOIN public.devices d ON d.organization_id = s.organization_id AND d.id = s.device_id
    WHERE s.refresh_token_hash = p_hash
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION public.lookup_enrollment_token_by_hash(p_hash TEXT)
RETURNS TABLE (
    token_id UUID,
    org_id UUID,
    intended_employee_id UUID,
    expires_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
    SELECT e.id, e.organization_id, e.intended_employee_id,
           e.expires_at, e.consumed_at, e.revoked_at
    FROM public.enrollment_tokens e
    WHERE e.token_hash = p_hash
    LIMIT 1;
$$;

-- Transfer ownership away from superuser to dedicated non-superuser owner
ALTER FUNCTION public.lookup_org_descriptor(TEXT) OWNER TO imai_lookup_owner;
ALTER FUNCTION public.lookup_user_for_login(TEXT, TEXT) OWNER TO imai_lookup_owner;
ALTER FUNCTION public.lookup_session_by_refresh_hash(TEXT) OWNER TO imai_lookup_owner;
ALTER FUNCTION public.lookup_enrollment_token_by_hash(TEXT) OWNER TO imai_lookup_owner;

-- Lock down execute privileges strictly
REVOKE ALL ON FUNCTION public.lookup_org_descriptor(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.lookup_user_for_login(TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.lookup_session_by_refresh_hash(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.lookup_enrollment_token_by_hash(TEXT) FROM PUBLIC;

-- Revoke unnecessary runtime EXECUTE on bootstrap-only helper `seed_organization_roles`
REVOKE ALL ON FUNCTION public.seed_organization_roles(UUID) FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'imai_app') THEN
        REVOKE ALL ON FUNCTION public.seed_organization_roles(UUID) FROM imai_app;
        GRANT EXECUTE ON FUNCTION public.lookup_org_descriptor(TEXT) TO imai_app;
        GRANT EXECUTE ON FUNCTION public.lookup_user_for_login(TEXT, TEXT) TO imai_app;
        GRANT EXECUTE ON FUNCTION public.lookup_session_by_refresh_hash(TEXT) TO imai_app;
        GRANT EXECUTE ON FUNCTION public.lookup_enrollment_token_by_hash(TEXT) TO imai_app;
    END IF;
END $$;
