# Phase 1 Completion Report — Server Foundation (Post-Remediation)

**Date:** 2026-12-18  
**Phase:** Phase 1 — Server Foundation  
**Remediation Baseline:** `ADR-016` (#1–#15) + `ADR-017` (Findings A–C & Additional Review)  
**Checkpoints:** `.checkpoints/imai_pre_remediation_phase1.tar.gz`, `.checkpoints/imai_pre_additional_remediation_abc.tar.gz`  
**Migrations:** `0001`, `0002`, `0003` (untouched) + `0004_phase1_audit_and_definer_hardening.sql`  
**Production Readiness:** **NOT claimed production-ready yet** (`PENDING HOST VALIDATION`)  
**Next Phase:** Phase 2 — Communication System *(**NOT started** — awaiting host verification & approval)*

---

## 1. Execution Status by Step
- **Step 2 — Foundation Review:** Completed. `ADR-015` + `ADR-016` documented; `openapi.yaml` aligned with all 38 `/api/v1/*` routes (`/.well-known/imai-server` and `POST /enrollments/accept` preserved).
- **Step 3 — Infrastructure (`deploy/`):** Completed & hardened. Multi-stage non-root `Dockerfile.api` builds both `imai-api` and `imai-bootstrap`; production `docker-compose.yml` mounts `0003_phase1_security_hardening.sql` and `03_roles_and_grants.sh`, forces non-superuser `imai_app` for `api`, exposes zero DB/Redis/MinIO host ports; `docker-compose.dev.yml` places `IMAI_CADDYFILE` on `caddy`; `Caddyfile.vps` and `Caddyfile.lan` block `/metrics` (`404`) and enforce full security headers including `Permissions-Policy`.
- **Step 4 — Backend Core:** Completed & hardened (`config`, `logging` with secret redaction, strict `httpx.DecodeJSON` + trusted-proxy `ClientIP` with IPv4-mapped IPv6 `.Unmap()`, `cache` atomic Lua rate limiter + `GETDEL` single-use MFA challenge store, `serverid` Ed25519 manifest signing, fail-closed `IMAI_SERVER_ID` and runtime DB role `rolsuper`/`rolbypassrls` checks in production, minimal public `/server/readiness` vs authenticated `/admin/health`).
- **Step 5 — Authentication, MFA & RBAC:** Completed & hardened (Argon2id + dummy verify timing equalization, `must_change_password` + `POST /auth/password/change`, split MFA `POST /auth/mfa/enroll` + `POST /auth/mfa/enroll/confirm` + single-use rate-limited `POST /auth/mfa/verify`, atomic CAS refresh rotation checking `user_status`/`device_status`, `ScopedGrant` RBAC enforcement preserving `scope_type`/`scope_id`, privilege-escalation & last-owner protections, session revocation on role change, rate-limited & `FOR UPDATE` serialized enrollment).
- **Step 6 — Organization & Employee:** Completed & hardened (typed `time.Time` scans, Go policy validations, `CreateEmployee` 0-row insert check, `Deactivate` revoking both sessions and active devices).
- **Step 7 — Audit & Backup:** Completed & hardened (per-org `pg_advisory_xact_lock`, monotonic `chain_seq`, recursive case-insensitive metadata redaction, structured error logging, streaming SHA-256 backup with unique `jobID` filename, `PGPASSWORD` env instead of argv URL, sidecar write verification, startup stale-job reconciler, explicit `--confirm-destructive` guard in `restore_encrypted.sh`).
- **Step 8 — Tests:** Unit tests updated/expanded (`auth/middleware_test.go`, `auth/token_test.go`, `audit/service_test.go`, `httpx/response_test.go`) and `tests/integration_security_test.go` expanded for live Linux host verification.
- **Step 9 — Documentation:** Completed (`ADR-016`, updated `openapi.yaml`, updated `phase1_completion_report.md`, and `docs/security/phase1_final_audit_report.md`).

---

## 2. Actual Verification Results vs. `PENDING HOST VALIDATION`

### Executed in This Container (Static Checks — PASS)
1. **Shell syntax (`bash -n`):** Passed on `03_roles_and_grants.sh`, `backup_encrypted.sh`, `restore_encrypted.sh`, and `generate_secrets.sh`.
2. **Go lexical & invariant scan (Python across all 29 `.go` files):** Balanced braces/parens/brackets, `0` stale `Principal.Permissions` references, `backups/handler.go` contains no `os.ReadFile` and passes parsed `PGPASSWORD` env (never raw `h.DatabaseURL` to `exec.CommandContext`).
3. **OpenAPI route parity:** All 38 `/api/v1/*` routes registered in `cmd/server/main.go` exist in `services/api/api/openapi.yaml` (`MISSING_FROM_OPENAPI: []`).
4. **Main wiring checks:** `auditSvc.Logger`, `pairH.Redis`, `rbacH.Redis`, `backupH.ReconcileStaleJobs(ctx)`, `/auth/mfa/enroll/confirm`, `/auth/password/change`, split `ReadinessPublic`/`ReadinessDetailed`, runtime `rolsuper OR rolbypassrls` check, and production `IMAI_SERVER_ID` fail-closed check all verified present.
5. **SQL parity:** Exact 42/42 table match between `ENABLE ROW LEVEL SECURITY` (`0001_init_hardened.sql`) and `FORCE ROW LEVEL SECURITY` (`0003_phase1_security_hardening.sql`); all 4 `SECURITY DEFINER` lookup functions revoke `PUBLIC` execute rights.
6. **Infra checks:** Both Caddyfiles block `/metrics` (`404`) and include `Permissions-Policy`; `docker-compose.yml` mounts `0003` + `03_roles_and_grants.sh`, enforces `imai_app`, exposes zero DB/Redis/MinIO host ports; `Dockerfile.api` builds `imai-bootstrap`.

### `PENDING HOST VALIDATION` (NOT Executed Here — No `go`/`docker`/`psql`/`redis-cli`/`age`/`rustc`/`flutter`/PyYAML)
1. `go mod tidy` (generate `go.sum`), `go vet ./...`, and `go build ./cmd/server ./cmd/bootstrap`
2. `go test -race ./...` (including newly added `audit` and `httpx` unit tests + updated `auth` tests)
3. `docker compose -f deploy/compose/docker-compose.yml config` and `up -d --build` + `caddy validate`
4. Live PostgreSQL 16 execution of `0001` → `0002` → `0003` → `03_roles_and_grants.sh` confirming `imai_app` has `rolsuper=false`, `rolbypassrls=false`, and `UPDATE`/`DELETE`/`TRUNCATE` on `audit_logs` fails
5. Live integration tests (`go test -tags=integration -v ./tests/...`):
   - Public `/api/v1/server/readiness` leaks no internal checks/latencies/disk info
   - `/metrics` returns `404` through Caddy
   - Concurrent refresh rotation yields strictly 1 winner and revokes family on reuse
   - MFA enroll → confirm → verify single-use replay rejected and brute force returns `429`
   - Employee and department-scoped Manager privilege escalation denied
   - Deactivation revokes active sessions and devices immediately
   - Concurrent `/enrollments/accept` enforces `max_devices_per_user`
   - Concurrent audit appends produce contiguous `chain_seq` with zero forks
   - Cross-organization RLS returns 0 rows
6. Full encrypted backup + checksum tamper refusal + clean DB restore drill (`backup_encrypted.sh` → `restore_encrypted.sh --confirm-destructive`)
7. `govulncheck` and container scan (Trivy)
8. **Phase 0 Hardware Gate:** OpenMLS + `flutter_rust_bridge` v2 + SQLCipher on physical Android & iOS devices (mandatory before Phase 2 E2EE)

---

## 3. Security Checklist (Phase 1)
- [x] HTTPS/TLS 1.3 via Caddy (VPS Let's Encrypt & Home Server internal CA; zero TLS bypass)
- [x] Security headers (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`)
- [x] `/metrics` blocked (`404`) on both VPS and LAN Caddyfiles
- [x] Non-superuser `NOBYPASSRLS` runtime role `imai_app` + startup enforcement check
- [x] `FORCE ROW LEVEL SECURITY` on all 42 org-scoped tables + 4 narrow `SECURITY DEFINER` pre-auth lookups
- [x] Linearized `audit_logs` hash chain (`pg_advisory_xact_lock` + `chain_seq`) + `REVOKE UPDATE, DELETE, TRUNCATE`
- [x] Argon2id + dummy verify timing equalization + `must_change_password` & `/auth/password/change`
- [x] Split MFA enrollment/confirmation + single-use Redis `GETDEL` challenge + brute-force rate limit
- [x] Refresh token atomic CAS rotation checking `user_status` and `device_status`
- [x] Scoped server-side RBAC (`ScopedGrant`) + escalation & last-owner guards
- [x] Rate-limited & row-locked (`FOR UPDATE`) device enrollment
- [x] Streaming SHA-256 encrypted backups + `PGPASSWORD` env + stale job reconciler + `--confirm-destructive` restore guard
- [ ] Host-level `go.sum`, `go test -race`, `govulncheck`, Trivy, and YAML parser validation (**PENDING HOST VALIDATION**)

---

## 4. Remaining Limitations / Backlog (Honest Disclosure)
1. **`backup_type: "objects"` / `"full"` returns `501 OBJECTS_BACKUP_NOT_IMPLEMENTED`:** MinIO object storage backup (`mc mirror`/`restic`) is deferred beyond Phase 1 API scope.
2. **Missing `go.sum`:** Must be generated via `go mod tidy` on a Go 1.23+ host before offline Docker builds.
3. **Verbatim FSF `agpl-3.0.txt`:** `LICENSE` currently holds a summary notice; replace with verbatim FSF AGPL-3.0 text before public release.
4. **No SQL `down` rollback migrations:** Only forward migrations (`0001`, `0002`, `0003`) exist.
5. **Initial KeyPackage `cipher_suite`:** `pairing/handler.go` stores `'pending_phase0_suite'` pending the Phase 0 OpenMLS hardware validation gate.
6. **Alert delivery:** `internal/alerts.LogNotifier` emits structured operational logs only; Telegram/WhatsApp adapters belong to Phase 4.
7. **Shell URL parser edge case:** `backup_encrypted.sh` and `restore_encrypted.sh` assume unencoded credentials in `DATABASE_URL` (avoid `%` URL-encoding or pass standard alphanumeric secrets).
8. **MinIO root vs service account:** `docker-compose.yml` supports `MINIO_ROOT_*` separately from `S3_*`, falling back to `S3_*` for compatibility; operators must provision a bucket-scoped MinIO service account in production.
9. **No built-in backup scheduler or chat auto-purge:** Use systemd timer/cron for backups; chat retention/purge intentionally stays in Phase 2.
