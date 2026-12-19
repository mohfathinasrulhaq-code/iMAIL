-- ============================================================================
-- iMAI Hardened PostgreSQL 16+ Baseline Schema (Phase 0 Deliverable)
-- Supersedes v1.0 scaffold. Apply via versioned migration tooling (e.g., goose).
-- All timestamps are UTC TIMESTAMPTZ. Zero plaintext message content on server.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- Shared trigger for updated_at consistency
CREATE OR REPLACE FUNCTION tg_set_updated_at()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

-- Helper for PostgreSQL RLS tenant isolation
CREATE OR REPLACE FUNCTION current_imai_org_id()
RETURNS UUID LANGUAGE sql STABLE AS $$
    SELECT NULLIF(current_setting('app.current_org_id', true), '')::uuid;
$$;

-- ----------------------------------------------------------------------------
-- 1. Organization & Server Identity
-- ----------------------------------------------------------------------------
CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug VARCHAR(80) NOT NULL UNIQUE,
    name VARCHAR(180) NOT NULL,
    timezone VARCHAR(64) NOT NULL DEFAULT 'Asia/Jakarta',
    status VARCHAR(24) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','suspended','closed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TRIGGER trg_organizations_updated_at BEFORE UPDATE ON organizations
    FOR EACH ROW EXECUTE FUNCTION tg_set_updated_at();

CREATE TABLE organization_settings (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    settings JSONB NOT NULL DEFAULT '{}'::jsonb,
    retention_days INTEGER NOT NULL DEFAULT 90 CHECK (retention_days >= 1),
    active_chat_days INTEGER NOT NULL DEFAULT 7 CHECK (active_chat_days >= 1),
    message_cooldown_seconds INTEGER NOT NULL DEFAULT 60 CHECK (message_cooldown_seconds >= 0),
    default_max_attachment_bytes BIGINT NOT NULL DEFAULT 104857600
        CHECK (default_max_attachment_bytes BETWEEN 1 AND 786432000),
    max_attachment_bytes BIGINT NOT NULL DEFAULT 786432000
        CHECK (max_attachment_bytes BETWEEN 1 AND 786432000),
    max_devices_per_user INTEGER NOT NULL DEFAULT 2 CHECK (max_devices_per_user BETWEEN 1 AND 10),
    require_mfa_privileged BOOLEAN NOT NULL DEFAULT true,
    allow_push_notifications BOOLEAN NOT NULL DEFAULT false,
    attendance_evidence_retention_days INTEGER NOT NULL DEFAULT 90
        CHECK (attendance_evidence_retention_days >= 1),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (default_max_attachment_bytes <= max_attachment_bytes)
);
CREATE TRIGGER trg_org_settings_updated_at BEFORE UPDATE ON organization_settings
    FOR EACH ROW EXECUTE FUNCTION tg_set_updated_at();

CREATE TABLE server_identities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    key_version INTEGER NOT NULL CHECK (key_version >= 1),
    public_key_ed25519 BYTEA NOT NULL CHECK (octet_length(public_key_ed25519) = 32),
    fingerprint_sha256 CHAR(64) NOT NULL UNIQUE,
    private_key_ref TEXT NOT NULL,
    lan_base_url TEXT,
    remote_base_url TEXT,
    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','rotated','revoked')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, key_version)
);

-- ----------------------------------------------------------------------------
-- 2. Identity, Org Hierarchy & Scoped RBAC
-- ----------------------------------------------------------------------------
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    username VARCHAR(100) NOT NULL,
    password_hash TEXT NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'invited'
        CHECK (status IN ('invited','active','suspended','disabled')),
    mfa_enabled BOOLEAN NOT NULL DEFAULT false,
    must_change_password BOOLEAN NOT NULL DEFAULT true,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_login_attempts >= 0),
    locked_until TIMESTAMPTZ,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, username),
    UNIQUE (organization_id, id)
);
CREATE TRIGGER trg_users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION tg_set_updated_at();

CREATE TABLE user_mfa_methods (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    method_type VARCHAR(20) NOT NULL CHECK (method_type IN ('totp','webauthn')),
    secret_ciphertext BYTEA NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE user_mfa_recovery_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    code_hash TEXT NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE departments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(120) NOT NULL,
    parent_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name),
    UNIQUE (organization_id, id),
    CHECK (parent_id IS NULL OR parent_id <> id),
    FOREIGN KEY (organization_id, parent_id) REFERENCES departments(organization_id, id)
);

CREATE TABLE teams (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    department_id UUID,
    name VARCHAR(120) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, department_id) REFERENCES departments(organization_id, id)
);

CREATE TABLE positions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    title VARCHAR(120) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, title),
    UNIQUE (organization_id, id)
);

CREATE TABLE employees (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID,
    employee_code VARCHAR(80) NOT NULL,
    full_name VARCHAR(180) NOT NULL,
    department_id UUID,
    team_id UUID,
    position_id UUID,
    manager_employee_id UUID,
    employment_status VARCHAR(24) NOT NULL DEFAULT 'active'
        CHECK (employment_status IN ('active','probation','leave','resigned','terminated')),
    profile_photo_object_key TEXT,
    hired_at DATE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, employee_code),
    UNIQUE (organization_id, id),
    UNIQUE (organization_id, user_id),
    CHECK (manager_employee_id IS NULL OR manager_employee_id <> id),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE SET NULL,
    FOREIGN KEY (organization_id, department_id) REFERENCES departments(organization_id, id),
    FOREIGN KEY (organization_id, team_id) REFERENCES teams(organization_id, id),
    FOREIGN KEY (organization_id, position_id) REFERENCES positions(organization_id, id),
    FOREIGN KEY (organization_id, manager_employee_id) REFERENCES employees(organization_id, id)
);
CREATE TRIGGER trg_employees_updated_at BEFORE UPDATE ON employees
    FOR EACH ROW EXECUTE FUNCTION tg_set_updated_at();

CREATE TABLE roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role_key VARCHAR(40) NOT NULL,
    display_name VARCHAR(80) NOT NULL,
    is_system BOOLEAN NOT NULL DEFAULT false,
    UNIQUE (organization_id, role_key),
    UNIQUE (organization_id, id)
);

CREATE TABLE permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    permission_key VARCHAR(100) NOT NULL UNIQUE,
    description TEXT
);

CREATE TABLE role_permissions (
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE user_roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,
    scope_type VARCHAR(24) NOT NULL DEFAULT 'organization'
        CHECK (scope_type IN ('organization','department','group','team')),
    scope_id UUID,
    assigned_by UUID,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (
        (scope_type = 'organization' AND scope_id IS NULL) OR
        (scope_type <> 'organization' AND scope_id IS NOT NULL)
    ),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, role_id) REFERENCES roles(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, assigned_by) REFERENCES users(organization_id, id) ON DELETE SET NULL
);
CREATE UNIQUE INDEX uq_user_roles_assignment
    ON user_roles (organization_id, user_id, role_id, scope_type, scope_id)
    NULLS NOT DISTINCT;

-- ----------------------------------------------------------------------------
-- 3. Devices, Sessions, Enrollment & Push Tokens
-- ----------------------------------------------------------------------------
CREATE TABLE devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    device_label VARCHAR(120),
    platform VARCHAR(24) NOT NULL CHECK (platform IN ('android','ios')),
    device_public_key BYTEA NOT NULL,
    mls_signature_key BYTEA NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','revoked','lost')),
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ,
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    UNIQUE (organization_id, id)
);
CREATE INDEX idx_devices_user_status ON devices(user_id, status);

CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    device_id UUID,
    token_family_id UUID NOT NULL DEFAULT gen_random_uuid(),
    refresh_token_hash TEXT NOT NULL UNIQUE,
    mfa_verified_at TIMESTAMPTZ,
    source_ip INET,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, device_id) REFERENCES devices(organization_id, id) ON DELETE SET NULL
);
CREATE INDEX idx_sessions_active ON sessions(user_id, revoked_at, expires_at);

CREATE TABLE enrollment_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    token_purpose VARCHAR(24) NOT NULL DEFAULT 'initial_enroll'
        CHECK (token_purpose IN ('initial_enroll','add_device')),
    created_by UUID NOT NULL,
    intended_employee_id UUID NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, created_by) REFERENCES users(organization_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, intended_employee_id) REFERENCES employees(organization_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_enrollment_tokens_open ON enrollment_tokens(expires_at) WHERE consumed_at IS NULL AND revoked_at IS NULL;

CREATE TABLE push_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    device_id UUID NOT NULL,
    provider VARCHAR(12) NOT NULL CHECK (provider IN ('fcm','apns')),
    token_ciphertext BYTEA NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, provider),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, device_id) REFERENCES devices(organization_id, id) ON DELETE CASCADE
);
CREATE TRIGGER trg_push_tokens_updated_at BEFORE UPDATE ON push_tokens
    FOR EACH ROW EXECUTE FUNCTION tg_set_updated_at();

-- ----------------------------------------------------------------------------
-- 4. Groups, Forums & MLS Delivery Service
-- ----------------------------------------------------------------------------
CREATE TABLE chat_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(160) NOT NULL,
    description TEXT,
    group_type VARCHAR(24) NOT NULL DEFAULT 'group'
        CHECK (group_type IN ('group','forum','announcement')),
    created_by UUID NOT NULL,
    current_epoch BIGINT NOT NULL DEFAULT 0 CHECK (current_epoch >= 0),
    next_server_seq BIGINT NOT NULL DEFAULT 1 CHECK (next_server_seq >= 1),
    removal_pending BOOLEAN NOT NULL DEFAULT false,
    cooldown_override_seconds INTEGER CHECK (cooldown_override_seconds IS NULL OR cooldown_override_seconds >= 0),
    is_archived BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, created_by) REFERENCES users(organization_id, id) ON DELETE RESTRICT
);

CREATE TABLE group_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    user_id UUID NOT NULL,
    member_role VARCHAR(24) NOT NULL DEFAULT 'member'
        CHECK (member_role IN ('owner','moderator','member')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    left_at TIMESTAMPTZ,
    added_by UUID,
    removed_by UUID,
    CHECK (left_at IS NULL OR left_at >= joined_at),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, added_by) REFERENCES users(organization_id, id) ON DELETE SET NULL,
    FOREIGN KEY (organization_id, removed_by) REFERENCES users(organization_id, id) ON DELETE SET NULL
);
CREATE UNIQUE INDEX uq_group_members_active ON group_members(group_id, user_id) WHERE left_at IS NULL;
CREATE INDEX idx_group_members_user_active ON group_members(user_id, group_id) WHERE left_at IS NULL;

CREATE TABLE device_mls_leaves (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    device_id UUID NOT NULL,
    user_id UUID NOT NULL,
    leaf_index INTEGER,
    added_epoch BIGINT NOT NULL CHECK (added_epoch >= 0),
    removed_epoch BIGINT CHECK (removed_epoch IS NULL OR removed_epoch >= added_epoch),
    PRIMARY KEY (group_id, device_id, added_epoch),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, device_id) REFERENCES devices(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE forum_threads (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    created_by UUID NOT NULL,
    title_ciphertext BYTEA NOT NULL CHECK (octet_length(title_ciphertext) BETWEEN 1 AND 8192),
    crypto_epoch BIGINT NOT NULL CHECK (crypto_epoch >= 0),
    is_locked BOOLEAN NOT NULL DEFAULT false,
    is_pinned BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, created_by) REFERENCES users(organization_id, id) ON DELETE RESTRICT
);

CREATE TABLE crypto_key_packages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    device_id UUID NOT NULL,
    cipher_suite VARCHAR(120) NOT NULL,
    key_package BYTEA NOT NULL CHECK (octet_length(key_package) BETWEEN 1 AND 32768),
    package_hash BYTEA NOT NULL CHECK (octet_length(package_hash) = 32),
    expires_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, device_id) REFERENCES devices(organization_id, id) ON DELETE CASCADE,
    UNIQUE (device_id, package_hash)
);
CREATE INDEX idx_key_packages_avail ON crypto_key_packages(user_id, device_id, expires_at)
    WHERE consumed_at IS NULL;

CREATE TABLE crypto_group_state_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    epoch BIGINT NOT NULL CHECK (epoch >= 0),
    event_type VARCHAR(24) NOT NULL
        CHECK (event_type IN ('welcome','commit','proposal','reinit','external_join')),
    sender_device_id UUID,
    target_device_id UUID,
    protocol_payload BYTEA NOT NULL CHECK (octet_length(protocol_payload) BETWEEN 1 AND 524288),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, sender_device_id) REFERENCES devices(organization_id, id) ON DELETE SET NULL,
    FOREIGN KEY (organization_id, target_device_id) REFERENCES devices(organization_id, id) ON DELETE SET NULL
);
-- Strictly linearize MLS commits: at most ONE commit/reinit/external_join per (group_id, epoch)
CREATE UNIQUE INDEX uq_crypto_commit_per_epoch
    ON crypto_group_state_events(group_id, epoch)
    WHERE event_type IN ('commit','reinit','external_join');
CREATE INDEX idx_crypto_events_group_epoch ON crypto_group_state_events(group_id, epoch);

-- ----------------------------------------------------------------------------
-- 5. Messaging, Chunked Attachments & Fail-Closed Archive
-- ----------------------------------------------------------------------------
CREATE TABLE messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    thread_id UUID,
    reply_to_message_id UUID,
    sender_user_id UUID NOT NULL,
    sender_device_id UUID,
    client_message_id UUID NOT NULL,
    server_seq BIGINT NOT NULL CHECK (server_seq >= 1),
    crypto_epoch BIGINT NOT NULL CHECK (crypto_epoch >= 0),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 131072),
    ciphertext_hash BYTEA NOT NULL CHECK (octet_length(ciphertext_hash) = 32),
    attachment_manifest BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_from_active_at TIMESTAMPTZ NOT NULL,
    UNIQUE (organization_id, id),
    UNIQUE (group_id, server_seq),
    UNIQUE (group_id, sender_user_id, client_message_id),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, thread_id) REFERENCES forum_threads(organization_id, id) ON DELETE SET NULL,
    FOREIGN KEY (organization_id, sender_user_id) REFERENCES users(organization_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, sender_device_id) REFERENCES devices(organization_id, id) ON DELETE SET NULL
);
CREATE INDEX idx_messages_group_seq ON messages(group_id, server_seq DESC);
CREATE INDEX idx_messages_group_epoch ON messages(group_id, crypto_epoch);
CREATE INDEX idx_messages_archive_due ON messages(expires_from_active_at);

CREATE TABLE upload_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    uploader_user_id UUID NOT NULL,
    uploader_device_id UUID NOT NULL,
    declared_size_bytes BIGINT NOT NULL CHECK (declared_size_bytes BETWEEN 1 AND 786432000),
    chunk_size_bytes INTEGER NOT NULL CHECK (chunk_size_bytes BETWEEN 1048576 AND 16777216),
    expected_sha256 BYTEA CHECK (expected_sha256 IS NULL OR octet_length(expected_sha256) = 32),
    object_key TEXT NOT NULL UNIQUE,
    multipart_upload_id TEXT,
    status VARCHAR(20) NOT NULL DEFAULT 'initiated'
        CHECK (status IN ('initiated','uploading','completed','aborted','expired')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, uploader_user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, uploader_device_id) REFERENCES devices(organization_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_upload_sessions_gc ON upload_sessions(expires_at) WHERE status IN ('initiated','uploading');

-- Deliberately NO ON DELETE CASCADE to messages so archiving/purging active messages
-- NEVER destroys attachment records or S3 object references.
CREATE TABLE message_attachments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    message_id UUID NOT NULL,
    upload_session_id UUID REFERENCES upload_sessions(id) ON DELETE SET NULL,
    object_key TEXT NOT NULL UNIQUE,
    ciphertext_size BIGINT NOT NULL CHECK (ciphertext_size BETWEEN 1 AND 786432000),
    ciphertext_sha256 BYTEA NOT NULL CHECK (octet_length(ciphertext_sha256) = 32),
    encrypted_metadata BYTEA,
    status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived','deleted')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_attachments_message ON message_attachments(message_id);

CREATE TABLE message_receipts (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    message_id UUID NOT NULL,
    user_id UUID NOT NULL,
    device_id UUID,
    receipt_type VARCHAR(16) NOT NULL CHECK (receipt_type IN ('delivered','read')),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (message_id, user_id, receipt_type),
    FOREIGN KEY (organization_id, message_id) REFERENCES messages(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_receipts_user_msg ON message_receipts(user_id, message_id);

-- Authoritative archive storage is MinIO/S3 object bundle (ADR-014)
CREATE TABLE archive_batches (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    range_start TIMESTAMPTZ NOT NULL,
    range_end TIMESTAMPTZ NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','running','verified','failed','purged')),
    object_key TEXT,
    item_count BIGINT CHECK (item_count IS NULL OR item_count >= 0),
    checksum_sha256 BYTEA CHECK (checksum_sha256 IS NULL OR octet_length(checksum_sha256) = 32),
    verified_at TIMESTAMPTZ,
    purged_at TIMESTAMPTZ,
    error_code VARCHAR(80),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (range_end > range_start),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE archived_message_index (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    archive_batch_id UUID NOT NULL,
    group_id UUID NOT NULL,
    original_message_id UUID NOT NULL UNIQUE,
    client_message_id UUID NOT NULL,
    server_seq BIGINT NOT NULL,
    sender_user_id UUID NOT NULL,
    sender_device_id UUID,
    crypto_epoch BIGINT NOT NULL,
    ciphertext_hash BYTEA NOT NULL CHECK (octet_length(ciphertext_hash) = 32),
    has_attachments BOOLEAN NOT NULL DEFAULT false,
    bundle_byte_offset BIGINT NOT NULL CHECK (bundle_byte_offset >= 0),
    bundle_byte_length INTEGER NOT NULL CHECK (bundle_byte_length > 0),
    original_created_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (organization_id, archive_batch_id) REFERENCES archive_batches(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_archived_idx_group_seq ON archived_message_index(group_id, server_seq DESC);

-- ----------------------------------------------------------------------------
-- 6. Workforce: Shifts, Attendance, Anomalies & Exports
-- ----------------------------------------------------------------------------
CREATE TABLE work_shifts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    starts_at TIME NOT NULL,
    ends_at TIME NOT NULL,
    -- If ends_at <= starts_at, shift spans midnight in organization timezone
    location_name VARCHAR(160),
    geofence_lat DOUBLE PRECISION,
    geofence_lng DOUBLE PRECISION,
    geofence_radius_m INTEGER CHECK (geofence_radius_m IS NULL OR geofence_radius_m > 0),
    selfie_required BOOLEAN NOT NULL DEFAULT false,
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    CHECK (
        (geofence_lat IS NULL AND geofence_lng IS NULL AND geofence_radius_m IS NULL) OR
        (geofence_lat IS NOT NULL AND geofence_lng IS NOT NULL AND geofence_radius_m IS NOT NULL)
    ),
    CHECK (
        geofence_lat IS NULL OR (geofence_lat BETWEEN -90 AND 90 AND geofence_lng BETWEEN -180 AND 180)
    ),
    FOREIGN KEY (organization_id, created_by) REFERENCES users(organization_id, id) ON DELETE RESTRICT
);

CREATE TABLE shift_assignments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    shift_id UUID NOT NULL,
    employee_id UUID NOT NULL,
    work_date DATE NOT NULL,
    assignment_status VARCHAR(20) NOT NULL DEFAULT 'assigned'
        CHECK (assignment_status IN ('assigned','cancelled','completed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (shift_id, employee_id, work_date),
    UNIQUE (organization_id, id, shift_id, employee_id, work_date),
    FOREIGN KEY (organization_id, shift_id) REFERENCES work_shifts(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, employee_id) REFERENCES employees(organization_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_shift_assign_emp_date ON shift_assignments(employee_id, work_date);

CREATE TABLE attendance_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    shift_id UUID NOT NULL,
    work_date DATE NOT NULL,
    code_hash TEXT NOT NULL,
    valid_from TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_by UUID NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (expires_at > valid_from),
    CHECK (expires_at <= valid_from + INTERVAL '24 hours'),
    UNIQUE (organization_id, id, shift_id, work_date),
    UNIQUE (organization_id, shift_id, work_date, code_hash),
    FOREIGN KEY (organization_id, shift_id) REFERENCES work_shifts(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, created_by) REFERENCES users(organization_id, id) ON DELETE RESTRICT
);

CREATE TABLE attendance_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    assignment_id UUID NOT NULL,
    shift_id UUID NOT NULL,
    work_date DATE NOT NULL,
    employee_id UUID NOT NULL,
    attendance_code_id UUID NOT NULL,
    check_in_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    gps_lat DOUBLE PRECISION CHECK (gps_lat IS NULL OR gps_lat BETWEEN -90 AND 90),
    gps_lng DOUBLE PRECISION CHECK (gps_lng IS NULL OR gps_lng BETWEEN -180 AND 180),
    gps_accuracy_m DOUBLE PRECISION CHECK (gps_accuracy_m IS NULL OR gps_accuracy_m >= 0),
    review_status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (review_status IN ('pending','approved','rejected','manual_review')),
    reviewed_by UUID,
    reviewed_at TIMESTAMPTZ,
    review_note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    UNIQUE (assignment_id),
    UNIQUE (attendance_code_id, employee_id),
    FOREIGN KEY (organization_id, assignment_id, shift_id, employee_id, work_date)
        REFERENCES shift_assignments(organization_id, id, shift_id, employee_id, work_date) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, attendance_code_id, shift_id, work_date)
        REFERENCES attendance_codes(organization_id, id, shift_id, work_date) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, reviewed_by) REFERENCES users(organization_id, id) ON DELETE SET NULL
);
CREATE INDEX idx_attendance_org_status_time ON attendance_records(organization_id, review_status, check_in_at DESC);

CREATE TABLE attendance_anomalies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    attendance_record_id UUID NOT NULL,
    flag_code VARCHAR(40) NOT NULL CHECK (flag_code IN (
        'outside_geofence','low_gps_accuracy','mock_location_hint',
        'late_check_in','early_check_in','missing_selfie','clock_skew'
    )),
    severity VARCHAR(12) NOT NULL CHECK (severity IN ('low','medium','high')),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, attendance_record_id) REFERENCES attendance_records(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE attendance_evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    attendance_record_id UUID NOT NULL,
    evidence_type VARCHAR(24) NOT NULL CHECK (evidence_type IN ('selfie','supporting_document')),
    object_key TEXT NOT NULL UNIQUE,
    sha256 BYTEA NOT NULL CHECK (octet_length(sha256) = 32),
    file_size_bytes BIGINT NOT NULL CHECK (file_size_bytes BETWEEN 1 AND 26214400),
    mime_type VARCHAR(80) NOT NULL,
    encryption_key_ref TEXT,
    captured_at_client TIMESTAMPTZ,
    uploaded_at_server TIMESTAMPTZ NOT NULL DEFAULT now(),
    retention_until TIMESTAMPTZ,
    FOREIGN KEY (organization_id, attendance_record_id) REFERENCES attendance_records(organization_id, id) ON DELETE CASCADE
);

-- ----------------------------------------------------------------------------
-- 7. Group Meetings, Integrations, AI Gateway & Operations
-- ----------------------------------------------------------------------------
CREATE TABLE meetings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID,
    title VARCHAR(180) NOT NULL,
    room_provider VARCHAR(40) NOT NULL DEFAULT 'livekit',
    provider_room_id TEXT UNIQUE,
    encryption_mode VARCHAR(24) NOT NULL DEFAULT 'dtls_srtp_transport'
        CHECK (encryption_mode IN ('dtls_srtp_transport')),
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ,
    created_by UUID NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'scheduled'
        CHECK (status IN ('scheduled','live','ended','cancelled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE SET NULL,
    FOREIGN KEY (organization_id, created_by) REFERENCES users(organization_id, id) ON DELETE RESTRICT
);

CREATE TABLE meeting_participants (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    meeting_id UUID NOT NULL,
    user_id UUID NOT NULL,
    joined_at TIMESTAMPTZ,
    left_at TIMESTAMPTZ,
    PRIMARY KEY (meeting_id, user_id),
    FOREIGN KEY (organization_id, meeting_id) REFERENCES meetings(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE integrations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider VARCHAR(40) NOT NULL CHECK (provider IN (
        'google_sheets','telegram','whatsapp_cloud','ai_claude','ai_gemini','ai_codex','ai_hermes','other'
    )),
    display_name VARCHAR(120) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'disabled'
        CHECK (status IN ('enabled','disabled','error')),
    secret_ciphertext BYTEA,
    secret_key_version INTEGER,
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, created_by) REFERENCES users(organization_id, id) ON DELETE RESTRICT
);
CREATE TRIGGER trg_integrations_updated_at BEFORE UPDATE ON integrations
    FOR EACH ROW EXECUTE FUNCTION tg_set_updated_at();

CREATE TABLE attendance_exports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    attendance_record_id UUID NOT NULL,
    integration_id UUID NOT NULL,
    external_sheet_id TEXT NOT NULL,
    external_row_ref TEXT,
    status VARCHAR(20) NOT NULL CHECK (status IN ('queued','exported','failed')),
    exported_at TIMESTAMPTZ,
    UNIQUE (attendance_record_id, integration_id),
    FOREIGN KEY (organization_id, attendance_record_id) REFERENCES attendance_records(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, integration_id) REFERENCES integrations(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE integration_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    integration_id UUID NOT NULL,
    event_type VARCHAR(80) NOT NULL,
    status VARCHAR(20) NOT NULL CHECK (status IN ('queued','success','failed','retrying')),
    safe_error_code VARCHAR(80),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, integration_id) REFERENCES integrations(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE ai_agents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    integration_id UUID NOT NULL,
    name VARCHAR(120) NOT NULL,
    model_name VARCHAR(120) NOT NULL,
    allowed_tools TEXT[] NOT NULL DEFAULT '{}',
    allowed_role_keys TEXT[] NOT NULL DEFAULT '{owner,manager}',
    monthly_budget_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (monthly_budget_usd_cents >= 0),
    is_enabled BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, integration_id) REFERENCES integrations(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE ai_usage_ledger (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id UUID NOT NULL,
    actor_user_id UUID NOT NULL,
    input_tokens INTEGER NOT NULL DEFAULT 0 CHECK (input_tokens >= 0),
    output_tokens INTEGER NOT NULL DEFAULT 0 CHECK (output_tokens >= 0),
    estimated_cost_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (estimated_cost_usd_cents >= 0),
    tools_invoked TEXT[] NOT NULL DEFAULT '{}',
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, agent_id) REFERENCES ai_agents(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, actor_user_id) REFERENCES users(organization_id, id) ON DELETE RESTRICT
);

CREATE TABLE backup_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    backup_type VARCHAR(20) NOT NULL CHECK (backup_type IN ('database','objects','full')),
    status VARCHAR(20) NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','running','verified','failed')),
    destination_reference TEXT NOT NULL,
    checksum_sha256 BYTEA CHECK (checksum_sha256 IS NULL OR octet_length(checksum_sha256) = 32),
    size_bytes BIGINT CHECK (size_bytes IS NULL OR size_bytes >= 0),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_backup_jobs_org_time ON backup_jobs(organization_id, created_at DESC);

-- Append-oriented tamper-evident audit logs.
-- Deployment role MUST execute: REVOKE UPDATE, DELETE ON audit_logs FROM imai_app;
CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor_user_id UUID,
    action VARCHAR(120) NOT NULL,
    resource_type VARCHAR(80) NOT NULL,
    resource_id UUID,
    outcome VARCHAR(20) NOT NULL CHECK (outcome IN ('success','denied','failure')),
    source_ip INET,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash BYTEA,
    entry_hash BYTEA,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, actor_user_id) REFERENCES users(organization_id, id) ON DELETE SET NULL
);
CREATE INDEX idx_audit_org_time ON audit_logs(organization_id, occurred_at DESC);

CREATE TABLE system_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
    severity VARCHAR(12) NOT NULL CHECK (severity IN ('info','warning','error','critical')),
    component VARCHAR(80) NOT NULL,
    event_code VARCHAR(100) NOT NULL,
    safe_details JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_system_events_sev_time ON system_events(severity, occurred_at DESC);

-- ----------------------------------------------------------------------------
-- 8. Row-Level Security (defense-in-depth tenant isolation)
-- ----------------------------------------------------------------------------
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
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY;', tbl);
        EXECUTE format(
            'CREATE POLICY %I_org_isolation ON %I USING (organization_id = current_imai_org_id()) WITH CHECK (organization_id = current_imai_org_id());',
            tbl, tbl
        );
    END LOOP;
END $$;

-- ----------------------------------------------------------------------------
-- 9. Seed Permission Keys
-- ----------------------------------------------------------------------------
INSERT INTO permissions(permission_key, description) VALUES
('org.manage','Manage organization settings and policies'),
('departments.manage','Manage departments'),
('teams.manage','Manage teams'),
('users.manage','Create and manage employee accounts and identities'),
('users.suspend','Suspend, reactivate, and deactivate accounts'),
('roles.manage','Assign roles and resource scopes'),
('devices.manage','Manage enrolled devices and revocations'),
('groups.manage','Create and manage groups and memberships'),
('forum.manage','Manage forum threads and locks'),
('messages.read','Read messages in assigned groups'),
('messages.send','Send encrypted group messages'),
('crypto.manage','Manage MLS KeyPackages and epoch events'),
('archive.read','Read archive jobs and retrieve group ciphertext archives'),
('archive.manage','Trigger archive runs and configure retention'),
('shifts.read','View shifts and own assignments'),
('shifts.manage','Create shifts, assignments, and attendance codes'),
('attendance.submit','Submit employee attendance evidence'),
('attendance.review','Review, approve, reject, or correct attendance'),
('attendance.export','Export approved attendance to Google Sheets'),
('meetings.join','Join authorized group meetings'),
('meetings.manage','Create and manage group meeting rooms'),
('integrations.manage','Manage external integrations and alert channels'),
('ai.manage','Manage AI agents, allowlists, and budgets'),
('ai.use','Invoke authorized AI agents with explicit handoff'),
('audit.read','Read append-oriented administrative audit logs'),
('backups.manage','Manage encrypted backup and restore operations'),
('health.read','Read system health and monitoring metrics')
ON CONFLICT (permission_key) DO NOTHING;
