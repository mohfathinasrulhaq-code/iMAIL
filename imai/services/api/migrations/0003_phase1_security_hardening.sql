-- ============================================================================
-- iMAI Phase 1 Security Hardening Migration: 0003_phase1_security_hardening.sql
-- Addresses Final Technical Audit Findings: #1, #2, #3, #5
--
-- Changes:
--   1. Add monotonic per-org `audit_logs.chain_seq` for deterministic hash-chain.
--   2. Enable `FORCE ROW LEVEL SECURITY` on all 42 org-scoped tables.
--   3. Add narrow `SECURITY DEFINER` pre-auth lookup functions with locked
--      `search_path = pg_catalog, public` and minimal return columns so the
--      non-superuser `imai_app` role never bypasses RLS elsewhere.
--   4. Add password_changed_at column on `users` supporting password policy.
--
-- IMPORTANT: Run `deploy/postgres/03_roles_and_grants.sh` (or equivalent SQL)
-- as DB admin to create non-superuser `imai_app` and apply least-privilege grants.
-- ============================================================================

-- 1. Monotonic per-org chain sequence for audit_logs (Finding #3)
ALTER TABLE audit_logs
    ADD COLUMN IF NOT EXISTS chain_seq BIGINT;

CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_org_chain_seq
    ON audit_logs(organization_id, chain_seq)
    WHERE chain_seq IS NOT NULL;

-- 2. Password change tracking (Finding #15)
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;

-- 3. FORCE ROW LEVEL SECURITY on all 42 org-scoped tables (Finding #2)
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'organization_settings','server_identities','users','user_mfa_methods',
        'user_mfa_recovery_codes','departments','teams','positions','employees',
        'roles','user_roles','devices','sessions','enrollment_tokens','push_tokens',
        'chat_groups','group_members','device_mls_leaves','forum_threads',
        'crypto_key_packages','crypto_group_state_events','messages','upload_sessions',
        'message_attachments','message_receipts','archive_batches','archived_message_index',
        'work_shifts','shift_assignments','attendance_codes','attendance_records',
        'attendance_anomalies','attendance_evidence','meetings','meeting_participants',
        'integrations','attendance_exports','integration_events','ai_agents',
        'ai_usage_ledger','backup_jobs','audit_logs'
    ] LOOP
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY;', tbl);
    END LOOP;
END $$;

-- 4. Narrow SECURITY DEFINER pre-auth lookup functions (Finding #1)
--    Locked search_path prevents search-path hijacking. Returns ONLY minimal fields.
CREATE OR REPLACE FUNCTION lookup_org_descriptor(p_org_slug TEXT)
RETURNS TABLE (org_id UUID, org_name VARCHAR(180))
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT o.id, o.name
    FROM public.organizations o
    WHERE o.slug = p_org_slug AND o.status = 'active'
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION lookup_user_for_login(p_org_slug TEXT, p_username TEXT)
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
SET search_path = pg_catalog, public
AS $$
    SELECT o.id, u.id, u.password_hash, u.status, u.mfa_enabled,
           u.must_change_password, u.failed_login_attempts, u.locked_until
    FROM public.organizations o
    JOIN public.users u ON u.organization_id = o.id
    WHERE o.slug = p_org_slug
      AND o.status = 'active'
      AND lower(u.username) = lower(p_username)
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION lookup_session_by_refresh_hash(p_hash TEXT)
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
SET search_path = pg_catalog, public
AS $$
    SELECT s.id, s.organization_id, s.user_id, s.device_id, s.token_family_id,
           s.mfa_verified_at, s.revoked_at, s.expires_at, u.status, d.status
    FROM public.sessions s
    JOIN public.users u ON u.organization_id = s.organization_id AND u.id = s.user_id
    LEFT JOIN public.devices d ON d.organization_id = s.organization_id AND d.id = s.device_id
    WHERE s.refresh_token_hash = p_hash
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION lookup_enrollment_token_by_hash(p_hash TEXT)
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
SET search_path = pg_catalog, public
AS $$
    SELECT e.id, e.organization_id, e.intended_employee_id,
           e.expires_at, e.consumed_at, e.revoked_at
    FROM public.enrollment_tokens e
    WHERE e.token_hash = p_hash
    LIMIT 1;
$$;

-- Restrict execution from PUBLIC (explicit GRANT issued only to imai_app in 03_roles_and_grants.sh)
REVOKE ALL ON FUNCTION lookup_org_descriptor(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION lookup_user_for_login(TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION lookup_session_by_refresh_hash(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION lookup_enrollment_token_by_hash(TEXT) FROM PUBLIC;
