# ADR-015: Phase 1 Canonical API Alignment & Pairing Split

- **Status:** Accepted (Phase 1 Approval)
- **Date:** 2026-12-18
- **Relates to:** `ADR-005`, `ADR-011`, `ADR-012`, `services/api/api/openapi.yaml`

## Context
The Phase 0 draft `openapi.yaml` used paths such as `/me/sessions`, `/server/descriptor`, `/employees/{id}/suspend`, `/admin/health`, `/admin/audit-logs`, and `/admin/backups/run`. The approved Phase 1 Server Foundation specification defines canonical paths `/auth/sessions`, `/server/info`, `/server/health`, `/server/readiness`, `/server/pairing`, `/employees/{id}/deactivate`, `/audit-logs`, `/backups`, and `/backups/{id}/status`.

Additionally, pairing must **not** duplicate or weaken the Phase 0 server discovery (`/.well-known/imai-server`) or device enrollment (`POST /enrollments/accept`) flows.

## Decision
1. **Canonical Phase 1 paths** are the primary REST contract under `/api/v1`:
   - `GET /api/v1/server/info`, `GET /api/v1/server/health`, `GET /api/v1/server/readiness`, `POST /api/v1/server/pairing`
   - `GET /api/v1/auth/sessions`, `DELETE /api/v1/auth/sessions/{id}`
   - `POST /api/v1/employees/{id}/deactivate` (plus `reactivate`)
   - `GET /api/v1/audit-logs`
   - `GET /api/v1/backups`, `POST /api/v1/backups`, `GET /api/v1/backups/{id}/status`
2. **Phase 0 Discovery & Enrollment preserved verbatim:**
   - `GET /.well-known/imai-server` (root well-known signed Ed25519 manifest)
   - `POST /api/v1/enrollments/accept` (unauthenticated device enrollment consuming single-use token and registering device + initial MLS KeyPackages)
3. **Clear separation for `POST /api/v1/server/pairing`:**
   - Admin-authenticated (`users.manage` + MFA for privileged roles) endpoint that mints a short-lived single-use enrollment token bound to an `intended_employee_id` and returns a signed QR payload referencing `lan_url`, `remote_url`, `server_id`, `org_id`, `fingerprint_sha256`, and the one-time token.
   - The mobile app consumes that QR payload, validates `/.well-known/imai-server` against `fingerprint_sha256`, then calls `POST /api/v1/enrollments/accept`.
4. **Backwards-compatible Phase 0 aliases retained:**
   - `GET /api/v1/admin/health` → delegates to the `health` handler (`health.read`)
   - `GET /api/v1/admin/audit-logs` → delegates to the `audit` handler (`audit.read` + MFA)
   - `POST /api/v1/admin/backups/run` → delegates to the `backups` create handler (`backups.manage` + MFA)
   - `GET /api/v1/server/descriptor` → delegates to the signed descriptor handler
   - `POST /api/v1/employees/{id}/suspend` → delegates to employee suspension handler (distinct status `suspended` vs terminal `disabled` deactivation)
   - `GET /api/v1/me/sessions` & `DELETE /api/v1/me/sessions/{id}` → delegate to session handlers

## Consequences
- Zero duplication of business logic or enrollment state.
- Clients built against either Phase 0 draft docs or Phase 1 canonical routes remain consistent.
- Deprecated aliases are marked `deprecated: true` in `openapi.yaml` and scheduled for review at Phase 5.
