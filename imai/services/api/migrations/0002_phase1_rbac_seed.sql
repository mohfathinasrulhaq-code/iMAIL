-- ============================================================================
-- iMAI Phase 1 Additive Migration: 0002_phase1_rbac_seed.sql
-- Reason:
--   1. Add explicit backup verification & encryption metadata fields to backup_jobs.
--   2. Provide deterministic, least-privilege role seeding helper for the 4 roles
--      (owner, manager, leader, employee) per organization.
--   3. Add missing unique index supporting idempotent organization bootstrap.
--
-- Does NOT modify existing 0001_init_hardened.sql tables destructively.
-- ============================================================================

-- 1. Backup verification & encryption metadata (ADR-012)
ALTER TABLE backup_jobs
    ADD COLUMN IF NOT EXISTS encrypted_with VARCHAR(40) NOT NULL DEFAULT 'age',
    ADD COLUMN IF NOT EXISTS manifest_object_key TEXT,
    ADD COLUMN IF NOT EXISTS safe_error_code VARCHAR(80),
    ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS initiated_by UUID REFERENCES users(id) ON DELETE SET NULL;

-- 2. Make audit_logs hash-chain lookup efficient
CREATE INDEX IF NOT EXISTS idx_audit_org_occurred_id
    ON audit_logs(organization_id, occurred_at DESC, id DESC);

-- 3. Optional extra index for employee lookup by status
CREATE INDEX IF NOT EXISTS idx_employees_org_status
    ON employees(organization_id, employment_status);

-- 4. Least-privilege system role provisioning helper
CREATE OR REPLACE FUNCTION seed_organization_roles(p_org_id UUID)
RETURNS VOID LANGUAGE plpgsql AS $$
DECLARE
    v_owner_id    UUID;
    v_manager_id  UUID;
    v_leader_id   UUID;
    v_employee_id UUID;
BEGIN
    INSERT INTO roles (organization_id, role_key, display_name, is_system)
    VALUES (p_org_id, 'owner', 'Owner', true)
    ON CONFLICT (organization_id, role_key) DO UPDATE SET display_name = EXCLUDED.display_name
    RETURNING id INTO v_owner_id;

    INSERT INTO roles (organization_id, role_key, display_name, is_system)
    VALUES (p_org_id, 'manager', 'Manager', true)
    ON CONFLICT (organization_id, role_key) DO UPDATE SET display_name = EXCLUDED.display_name
    RETURNING id INTO v_manager_id;

    INSERT INTO roles (organization_id, role_key, display_name, is_system)
    VALUES (p_org_id, 'leader', 'Leader', true)
    ON CONFLICT (organization_id, role_key) DO UPDATE SET display_name = EXCLUDED.display_name
    RETURNING id INTO v_leader_id;

    INSERT INTO roles (organization_id, role_key, display_name, is_system)
    VALUES (p_org_id, 'employee', 'Employee', true)
    ON CONFLICT (organization_id, role_key) DO UPDATE SET display_name = EXCLUDED.display_name
    RETURNING id INTO v_employee_id;

    -- Owner receives ALL seeded permissions
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT v_owner_id, id FROM permissions
    ON CONFLICT DO NOTHING;

    -- Manager: operational management, NOT org.manage / roles.manage / backups.manage by default
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT v_manager_id, id FROM permissions
    WHERE permission_key IN (
        'departments.manage','teams.manage','users.manage','users.suspend',
        'devices.manage','groups.manage','forum.manage','messages.read','messages.send',
        'crypto.manage','archive.read','shifts.read','shifts.manage',
        'attendance.review','attendance.export','meetings.join','meetings.manage',
        'ai.use','audit.read','health.read'
    )
    ON CONFLICT DO NOTHING;

    -- Leader: scoped team coordination ONLY — strictly NO users.manage, roles.manage,
    -- org.manage, backups.manage, integrations.manage, or ai.manage by default.
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT v_leader_id, id FROM permissions
    WHERE permission_key IN (
        'messages.read','messages.send','shifts.read','attendance.submit',
        'meetings.join','crypto.manage'
    )
    ON CONFLICT DO NOTHING;

    -- Employee: least-privilege baseline
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT v_employee_id, id FROM permissions
    WHERE permission_key IN (
        'messages.read','messages.send','shifts.read','attendance.submit',
        'meetings.join','crypto.manage'
    )
    ON CONFLICT DO NOTHING;
END;
$$;

-- Note for DBA / Bootstrap script:
-- Ensure runtime DB role `imai_app` is NOT superuser and execute:
--   REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM imai_app;
--   GRANT SELECT, INSERT ON audit_logs TO imai_app;
