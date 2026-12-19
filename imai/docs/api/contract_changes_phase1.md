# API Contract Changes & Migration Plan — Phase 1

## Summary of Contract Changes (`0.1.0-phase0` → `1.0.0-phase1`)

| Domain | Phase 0 Path | Phase 1 Canonical Path | Status | Behavior / Note |
|---|---|---|---|---|
| Discovery | `GET /.well-known/imai-server` | `GET /.well-known/imai-server` | **Preserved** | Public root signed Ed25519 manifest |
| Discovery | `GET /api/v1/server/descriptor` | `GET /api/v1/server/info` | **Canonical + Alias** | Returns version, capabilities, signed identity descriptor |
| Health | `GET /api/v1/admin/health` | `GET /api/v1/server/health` & `/readiness` | **Canonical + Alias** | Liveness (`/health`, public minimal) vs Readiness (`/readiness`, detailed requires auth/internal); `/admin/health` retained (`health.read`) |
| Pairing | `POST /api/v1/admin/enrollment-tokens` | `POST /api/v1/server/pairing` | **Canonical + Alias** | Admin creates signed QR pairing package + one-time token; does **not** replace `POST /enrollments/accept` |
| Enrollment | `POST /api/v1/enrollments/accept` | `POST /api/v1/enrollments/accept` | **Preserved** | Device consumes one-time token & registers public keys |
| Sessions | `GET/DELETE /api/v1/me/sessions` | `GET/DELETE /api/v1/auth/sessions` | **Canonical + Alias** | Lists & revokes own sessions (or any user's session if `devices.manage`+MFA) |
| Employees | `POST /api/v1/employees/{id}/suspend` | `POST /api/v1/employees/{id}/deactivate` | **Canonical + Distinct** | `deactivate` sets account `disabled` + terminates sessions; `suspend` sets `suspended` (reversible) |
| Audit | `GET /api/v1/admin/audit-logs` | `GET /api/v1/audit-logs` | **Canonical + Alias** | Requires `audit.read` + MFA for privileged roles |
| Backups | `POST /api/v1/admin/backups/run` | `GET/POST /api/v1/backups`, `GET /api/v1/backups/{id}/status` | **Canonical + Alias** | Requires `backups.manage` + MFA |
| Org | `GET/PATCH /api/v1/organization` | `GET/PATCH /api/v1/organization` | **Preserved** | Added departments/positions/teams endpoints for Phase 1 org management |
| RBAC | `GET/POST /api/v1/roles` | `GET/POST /api/v1/roles`, `PUT /api/v1/users/{id}/roles` | **Preserved** | Scoped role assignments audited |

## Database Migration Plan (Phase 1)
1. **`0001_init_hardened.sql`** (Phase 0 baseline, unchanged): 46 tables, 42 RLS policies, 69 composite FKs, 27 permission keys.
2. **`0002_phase1_rbac_seed.sql`** (Phase 1 additive migration — **no breaking schema change**):
   - Adds `backup_jobs.safe_error_code` (`VARCHAR(80)`) and `backup_jobs.verification_note` (`TEXT`) for non-secret backup status reporting.
   - Adds `backup_jobs.encrypted_with` (`VARCHAR(40)`) to record `age`/`restic` envelope metadata explicitly.
   - Adds `backup_jobs.manifest_object_key` (`TEXT`) for integrity verification reference.
   - Adds `seed_organization_roles(p_org_id UUID)` PL/pgSQL helper provisioning the 4 system roles (`owner`, `manager`, `leader`, `employee`) with **strict least-privilege default permissions** (Leader does NOT get `users.manage`, `roles.manage`, `org.manage`, `backups.manage`, `ai.manage`, or `integrations.manage` by default).
   - Notes least-privilege PostgreSQL grants for runtime role `imai_app` (`REVOKE UPDATE, DELETE ON audit_logs`).
   - Leaves `0001_init_hardened.sql` intact and reversible conceptually (additive columns only).

## Zero-Breaking Policy
- No chat plaintext columns added.
- No auto-purge chat worker enabled in Phase 1 (deferred to Phase 2 after archive verification).
- No DM or 1:1 call endpoints exist anywhere.
