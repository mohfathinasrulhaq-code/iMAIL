# Database Schema Review — Baseline v1.0 → Hardened `0001_init_hardened.sql`

## Critical Defects Fixed from `iMAI_PostgreSQL_Schema_v1.0.sql`

| Severity | v1.0 Table / Issue | Impact | Fix in `0001_init_hardened.sql` |
|---|---|---|---|
| **CRITICAL** | `user_roles` PK `(user_id, role_id, scope_type, scope_id)` | Forces `scope_id NOT NULL`, breaking organization-wide roles. | Surrogate `id` PK + `CHECK` on `scope_type`/`scope_id` + `UNIQUE NULLS NOT DISTINCT` (PostgreSQL 15+). |
| **CRITICAL** | `crypto_group_state_events` `UNIQUE (group_id, epoch, id)` | Always unique due to random `id`; concurrent Commits can **fork MLS group state**. | Partial unique index `uq_crypto_commit_per_epoch` on `(group_id, epoch) WHERE event_type IN ('commit','reinit','external_join')` + `chat_groups.current_epoch` + `removal_pending`. |
| **CRITICAL** | `message_attachments` `ON DELETE CASCADE` on `messages(id)` | Purging active messages after archiving silently deletes attachment metadata and S3 refs. | Removed cascade FK to `messages`; added `status` (`active`, `archived`, `deleted`) and composite FK to `chat_groups`. |
| **CRITICAL** | `archived_messages` dual-storage & missing columns | Ambiguous checksum authority vs. `archive_batches.object_key`; drops `sender_device_id`, `attachment_manifest`, `server_seq`. | Replaced with lightweight `archived_message_index` referencing authoritative MinIO/S3 bundle (`ADR-014`). |
| **HIGH** | `group_members` PK `(group_id, user_id)` with `left_at` | Re-adding a removed employee overwrites historical join/leave audit trail. | Surrogate `id` PK + partial unique index `WHERE left_at IS NULL` to preserve membership intervals. |
| **HIGH** | Single-column FKs across tenant tables | Cross-organization references possible on app bugs. | Composite `(organization_id, id)` `UNIQUE` + `FOREIGN KEY` constraints + PostgreSQL Row-Level Security (RLS) policies. |
| **HIGH** | `attendance_records` cross-row consistency | DB allowed mismatched `employee_id`, `shift_id`, or `work_date` between assignment & code. | Composite unique keys on `shift_assignments` and `attendance_codes` enforced by composite FKs on `attendance_records`. |
| **HIGH** | Missing `messages.server_seq` & size bounds | Clock skew breaks offline delta sync; huge blobs could be stuffed into `BYTEA`. | Per-group monotonic `server_seq BIGINT` + `octet_length(ciphertext) BETWEEN 1 AND 131072` + SHA-256 length check. |
| **MEDIUM** | Missing `sessions.token_family_id` | Cannot detect stolen refresh-token replay. | Added `token_family_id`, `mfa_verified_at`, `last_used_at`, `source_ip`, unique `refresh_token_hash`. |
| **MEDIUM** | Missing `updated_at` triggers | `updated_at` remained stale at insert timestamp. | Shared `tg_set_updated_at()` function attached to mutable tables. |
| **MEDIUM** | Missing geofence/GPS/hash `CHECK` constraints | Invalid coords or partial geofences accepted. | Added lat/lng/accuracy range checks, all-or-nothing geofence check, and 32-byte SHA-256 checks. |
| **MEDIUM** | `audit_logs` lacked tamper evidence | Standard writable table. | Added `prev_hash` / `entry_hash` SHA-256 chain columns + deployment note to `REVOKE UPDATE, DELETE` from app role. |

## Missing Entities Added
1. `server_identities` — Ed25519 long-lived identity key metadata & QR fingerprint pinning (`FR-SRV-002`).
2. `teams` — Completes `user_roles.scope_type = 'team'` (`SRS §3`).
3. `user_mfa_methods` & `user_mfa_recovery_codes` — Real TOTP/WebAuthn & recovery storage (`ADR-011`).
4. `forum_threads` — Forum topics with encrypted titles (`FR-MSG-001..012`).
5. `upload_sessions` — Resumable chunked 750 MB attachment tracking (`ADR-008`).
6. `archived_message_index` — Metadata index pointing to authoritative S3/MinIO bundles (`ADR-014`).
7. `attendance_anomalies` — Structured GPS/selfie/time risk flags (`FR-ATT-007`).
8. `attendance_exports` — Idempotent Google Sheets sync tracking (`FR-ATT-010`).
9. `ai_agents` & `ai_usage_ledger` — Tool allowlists, role restrictions, and USD budget ledger (`FR-INT-003`).
10. `device_mls_leaves` — Tracks device-to-MLS leaf index mapping per group epoch (`ADR-007`).

## Permissions Seed Delta
Added: `departments.manage`, `teams.manage`, `users.suspend`, `devices.manage`, `messages.read`, `forum.manage`, `crypto.manage`, `archive.read`, `archive.manage`, `shifts.read`, `attendance.submit`, `attendance.export`, `meetings.join`, `ai.use`.
