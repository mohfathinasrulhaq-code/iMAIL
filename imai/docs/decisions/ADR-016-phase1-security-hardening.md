# ADR-016: Phase 1 Security Hardening Adjustments

- **Status:** Accepted (Phase 1 Remediation)
- **Date:** 2026-12-18
- **Relates to:** `ADR-011`, `ADR-012`, `ADR-015`, `0003_phase1_security_hardening.sql`

## Context
The Phase 1 Final Technical Audit identified critical issues in pre-auth RLS lookups, MFA enrollment confirmation vs. login challenge verification, scoped RBAC enforcement, `audit_logs` hash-chain concurrency, `/metrics` proxy exposure, and streaming backup safety.

## Decisions
1. **Narrow `SECURITY DEFINER` Pre-Auth Lookups (Finding #1 & #2):**
   - Runtime API connects strictly as non-superuser `imai_app` (`NOBYPASSRLS`) with `FORCE ROW LEVEL SECURITY` enabled on all 42 org-scoped tables.
   - Four minimal `SECURITY DEFINER` functions with locked `search_path = pg_catalog, public` (`lookup_org_descriptor`, `lookup_user_for_login`, `lookup_session_by_refresh_hash`, `lookup_enrollment_token_by_hash`) resolve pre-auth context without ever exposing table reads outside RLS.
2. **Split MFA Enrollment Confirmation from Login Challenge (Finding #4):**
   - `POST /api/v1/auth/mfa/enroll/confirm` (authenticated) verifies a newly enrolled TOTP secret, disables previous secrets, invalidates old recovery codes, and marks `mfa_enabled = true`.
   - `POST /api/v1/auth/mfa/verify` (public challenge flow) verifies single-use `mfa_challenge_token` (consumed atomically via Redis `GETDEL`) with rate limiting (`5 attempts / 5 min`).
   - Re-enrolling MFA when `mfa_enabled = true` requires current password verification.
3. **Password Change Endpoint & Policy (Finding #15):**
   - Added `POST /api/v1/auth/password/change` (authenticated) enforcing current password verification, Argon2id hashing, updating `password_changed_at`, clearing `must_change_password`, and revoking other active sessions.
4. **Scoped RBAC Grants (Finding #8):**
   - `Principal` stores `[]ScopedGrant` preserving `scope_type` (`organization`, `department`, `team`, `group`) and `scope_id`. Organization-wide privileged endpoints require `organization`-scoped grants; `RequireScopedPermission` validates resource-level boundaries.
5. **Advisory-Locked Linear Audit Chain (Finding #3):**
   - Each organization acquires `pg_advisory_xact_lock` before allocating `chain_seq` and computing `entry_hash`. Recursive case-insensitive key redaction prevents nested secret leaks.
6. **Metrics Isolation (Finding #9):**
   - Caddy explicitly denies `/metrics` with `404` on both VPS and LAN profiles, and readiness splits public summary (`status`) from detailed checks (`health.read`).
7. **Streaming Encrypted Backups (Finding #13):**
   - `pg_dump` receives credentials via `PGPASSWORD` env (never CLI args); SHA-256 hashes stream via `io.Copy` (constant memory); filenames include `jobID`; `restore_encrypted.sh` requires explicit `--confirm-destructive` before restoring over an existing database.
