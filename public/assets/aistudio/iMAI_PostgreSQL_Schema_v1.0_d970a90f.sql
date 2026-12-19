-- iMAI PostgreSQL schema baseline v1.0
-- Initial DDL scaffold. Review before production; apply through versioned migrations.
-- All timestamps are UTC timestamptz. Message payloads are ciphertext only.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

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

CREATE TABLE organization_settings (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    settings JSONB NOT NULL DEFAULT '{}'::jsonb,
    retention_days INTEGER NOT NULL DEFAULT 90 CHECK (retention_days >= 1),
    active_chat_days INTEGER NOT NULL DEFAULT 7 CHECK (active_chat_days >= 1),
    message_cooldown_seconds INTEGER NOT NULL DEFAULT 60 CHECK (message_cooldown_seconds >= 0),
    max_attachment_bytes BIGINT NOT NULL DEFAULT 786432000
        CHECK (max_attachment_bytes BETWEEN 1 AND 786432000),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    username VARCHAR(100) NOT NULL,
    password_hash TEXT NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'invited'
        CHECK (status IN ('invited','active','suspended','disabled')),
    mfa_enabled BOOLEAN NOT NULL DEFAULT false,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, username),
    UNIQUE (organization_id, id)
);

CREATE TABLE departments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(120) NOT NULL,
    parent_id UUID REFERENCES departments(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name),
    UNIQUE (organization_id, id)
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
    user_id UUID UNIQUE REFERENCES users(id) ON DELETE SET NULL,
    employee_code VARCHAR(80) NOT NULL,
    full_name VARCHAR(180) NOT NULL,
    department_id UUID,
    position_id UUID,
    manager_employee_id UUID REFERENCES employees(id) ON DELETE SET NULL,
    employment_status VARCHAR(24) NOT NULL DEFAULT 'active'
        CHECK (employment_status IN ('active','probation','leave','resigned','terminated')),
    profile_photo_object_key TEXT,
    hired_at DATE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, employee_code),
    UNIQUE (organization_id, id),
    FOREIGN KEY (organization_id, department_id)
        REFERENCES departments(organization_id, id),
    FOREIGN KEY (organization_id, position_id)
        REFERENCES positions(organization_id, id)
);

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
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    role_id UUID NOT NULL,
    scope_type VARCHAR(24) NOT NULL DEFAULT 'organization'
        CHECK (scope_type IN ('organization','department','group','team')),
    scope_id UUID,
    assigned_by UUID REFERENCES users(id) ON DELETE SET NULL,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, role_id, scope_type, scope_id),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, role_id) REFERENCES roles(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE devices (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    device_label VARCHAR(120),
    platform VARCHAR(24) NOT NULL CHECK (platform IN ('android','ios')),
    device_public_key BYTEA,
    status VARCHAR(24) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active','revoked','lost')),
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ,
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    UNIQUE (organization_id, id)
);

CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    device_id UUID,
    refresh_token_hash TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, device_id) REFERENCES devices(organization_id, id) ON DELETE SET NULL
);

CREATE TABLE enrollment_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    created_by UUID NOT NULL REFERENCES users(id),
    intended_employee_id UUID,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE push_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    device_id UUID NOT NULL,
    provider VARCHAR(12) NOT NULL CHECK (provider IN ('fcm','apns')),
    token_ciphertext BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, provider),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, device_id) REFERENCES devices(organization_id, id) ON DELETE CASCADE
);

CREATE TABLE chat_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(160) NOT NULL,
    description TEXT,
    group_type VARCHAR(24) NOT NULL DEFAULT 'group'
        CHECK (group_type IN ('group','forum','announcement')),
    created_by UUID NOT NULL REFERENCES users(id),
    is_archived BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id)
);

CREATE TABLE group_members (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    user_id UUID NOT NULL,
    member_role VARCHAR(24) NOT NULL DEFAULT 'member'
        CHECK (member_role IN ('owner','moderator','member')),
    joined_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    left_at TIMESTAMPTZ,
    added_by UUID REFERENCES users(id),
    PRIMARY KEY (group_id, user_id),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE
);

-- Public MLS KeyPackages only. Private keys remain on user devices.
CREATE TABLE crypto_key_packages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL,
    device_id UUID NOT NULL,
    cipher_suite VARCHAR(120) NOT NULL,
    key_package BYTEA NOT NULL,
    package_hash BYTEA NOT NULL,
    expires_at TIMESTAMPTZ,
    consumed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, user_id) REFERENCES users(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, device_id) REFERENCES devices(organization_id, id) ON DELETE CASCADE,
    UNIQUE (device_id, package_hash)
);

CREATE TABLE crypto_group_state_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    epoch BIGINT NOT NULL,
    event_type VARCHAR(24) NOT NULL
        CHECK (event_type IN ('welcome','commit','proposal','reinit','external_join')),
    sender_device_id UUID REFERENCES devices(id) ON DELETE SET NULL,
    protocol_payload BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE,
    UNIQUE (group_id, epoch, id)
);

CREATE TABLE messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL,
    sender_user_id UUID NOT NULL,
    sender_device_id UUID,
    client_message_id UUID NOT NULL,
    crypto_epoch BIGINT,
    ciphertext BYTEA NOT NULL,
    ciphertext_hash BYTEA NOT NULL,
    attachment_manifest BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_from_active_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (organization_id, group_id) REFERENCES chat_groups(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, sender_user_id) REFERENCES users(organization_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (organization_id, sender_device_id) REFERENCES devices(organization_id, id) ON DELETE SET NULL,
    UNIQUE (group_id, sender_user_id, client_message_id)
);

CREATE INDEX idx_messages_group_created ON messages(group_id, created_at DESC);
CREATE INDEX idx_messages_archive_due ON messages(expires_from_active_at);

CREATE TABLE message_attachments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    object_key TEXT NOT NULL UNIQUE,
    ciphertext_size BIGINT NOT NULL CHECK (ciphertext_size > 0 AND ciphertext_size <= 786432000),
    ciphertext_sha256 BYTEA NOT NULL,
    encrypted_metadata BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE message_receipts (
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    receipt_type VARCHAR(16) NOT NULL CHECK (receipt_type IN ('delivered','read')),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (message_id, user_id, receipt_type)
);

CREATE TABLE archive_batches (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    group_id UUID NOT NULL REFERENCES chat_groups(id) ON DELETE CASCADE,
    range_start TIMESTAMPTZ NOT NULL,
    range_end TIMESTAMPTZ NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','running','verified','failed','purged')),
    object_key TEXT,
    item_count BIGINT,
    checksum BYTEA,
    verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (range_end > range_start)
);

CREATE TABLE archived_messages (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    archive_batch_id UUID NOT NULL REFERENCES archive_batches(id) ON DELETE CASCADE,
    original_message_id UUID NOT NULL,
    group_id UUID NOT NULL,
    sender_user_id UUID NOT NULL,
    crypto_epoch BIGINT,
    ciphertext BYTEA NOT NULL,
    ciphertext_hash BYTEA NOT NULL,
    original_created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (archive_batch_id, original_message_id)
);

CREATE TABLE work_shifts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    starts_at TIME NOT NULL,
    ends_at TIME NOT NULL,
    location_name VARCHAR(160),
    geofence_lat DOUBLE PRECISION,
    geofence_lng DOUBLE PRECISION,
    geofence_radius_m INTEGER CHECK (geofence_radius_m IS NULL OR geofence_radius_m > 0),
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_by UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, id)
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
    FOREIGN KEY (organization_id, shift_id) REFERENCES work_shifts(organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, employee_id) REFERENCES employees(organization_id, id) ON DELETE CASCADE,
    UNIQUE (shift_id, employee_id, work_date)
);

CREATE TABLE attendance_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    shift_id UUID NOT NULL,
    work_date DATE NOT NULL,
    code_hash TEXT NOT NULL,
    valid_from TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_by UUID NOT NULL REFERENCES users(id),
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (organization_id, shift_id) REFERENCES work_shifts(organization_id, id) ON DELETE CASCADE,
    CHECK (expires_at > valid_from),
    CHECK (expires_at <= valid_from + INTERVAL '24 hours')
);

CREATE TABLE attendance_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    assignment_id UUID NOT NULL REFERENCES shift_assignments(id) ON DELETE RESTRICT,
    employee_id UUID NOT NULL REFERENCES employees(id) ON DELETE RESTRICT,
    attendance_code_id UUID NOT NULL REFERENCES attendance_codes(id) ON DELETE RESTRICT,
    check_in_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    gps_lat DOUBLE PRECISION,
    gps_lng DOUBLE PRECISION,
    gps_accuracy_m DOUBLE PRECISION,
    review_status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (review_status IN ('pending','approved','rejected','manual_review')),
    reviewed_by UUID REFERENCES users(id),
    reviewed_at TIMESTAMPTZ,
    review_note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (assignment_id),
    UNIQUE (attendance_code_id, employee_id)
);

CREATE TABLE attendance_evidence (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    attendance_record_id UUID NOT NULL REFERENCES attendance_records(id) ON DELETE CASCADE,
    evidence_type VARCHAR(20) NOT NULL CHECK (evidence_type IN ('selfie','supporting_document')),
    object_key TEXT NOT NULL,
    sha256 BYTEA NOT NULL,
    captured_at_client TIMESTAMPTZ,
    uploaded_at_server TIMESTAMPTZ NOT NULL DEFAULT now(),
    retention_until TIMESTAMPTZ
);

CREATE TABLE meetings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    title VARCHAR(180) NOT NULL,
    room_provider VARCHAR(40) NOT NULL DEFAULT 'livekit',
    provider_room_id TEXT,
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ,
    created_by UUID NOT NULL REFERENCES users(id),
    status VARCHAR(20) NOT NULL DEFAULT 'scheduled'
        CHECK (status IN ('scheduled','live','ended','cancelled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE meeting_participants (
    meeting_id UUID NOT NULL REFERENCES meetings(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    joined_at TIMESTAMPTZ,
    left_at TIMESTAMPTZ,
    PRIMARY KEY (meeting_id, user_id)
);

CREATE TABLE integrations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    provider VARCHAR(40) NOT NULL,
    display_name VARCHAR(120) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'disabled'
        CHECK (status IN ('enabled','disabled','error')),
    secret_reference TEXT,
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_by UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE integration_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    integration_id UUID NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
    event_type VARCHAR(80) NOT NULL,
    status VARCHAR(20) NOT NULL CHECK (status IN ('queued','success','failed','retrying')),
    safe_error_code VARCHAR(80),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE backup_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    backup_type VARCHAR(20) NOT NULL CHECK (backup_type IN ('database','objects','full')),
    status VARCHAR(20) NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued','running','verified','failed')),
    destination_reference TEXT NOT NULL,
    checksum BYTEA,
    size_bytes BIGINT,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(120) NOT NULL,
    resource_type VARCHAR(80) NOT NULL,
    resource_id UUID,
    outcome VARCHAR(20) NOT NULL CHECK (outcome IN ('success','denied','failure')),
    source_ip INET,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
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

-- Seed permission keys. Role-to-permission assignments are provisioned by application migration.
INSERT INTO permissions(permission_key, description) VALUES
('org.manage','Manage organization settings'),
('users.manage','Create and manage employee accounts'),
('roles.manage','Assign roles and scopes'),
('groups.manage','Create and manage groups'),
('messages.send','Send group messages'),
('shifts.manage','Manage shifts and assignments'),
('attendance.review','Review attendance'),
('meetings.manage','Create and manage group meetings'),
('integrations.manage','Manage external integrations'),
('ai.manage','Manage AI agents and provider configuration'),
('audit.read','Read administrative audit logs'),
('backups.manage','Manage backup and restore operations'),
('health.read','Read system health')
ON CONFLICT (permission_key) DO NOTHING;
