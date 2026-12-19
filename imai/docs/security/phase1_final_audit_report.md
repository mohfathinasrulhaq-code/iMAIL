# iMAI — Phase 1 Final Technical Audit Report (Post-Remediation)

**Date:** 2026-12-18  
**Scope:** Phase 1 — Server Foundation ONLY (NO Phase 2 features)  
**Pre-Remediation Checkpoints:** `.checkpoints/imai_pre_remediation_phase1.tar.gz`, `.checkpoints/imai_pre_additional_remediation_abc.tar.gz`  
**ADR References:** `docs/decisions/ADR-016-phase1-security-hardening.md`, `docs/decisions/ADR-017-ratelimit-failclosed-audit-v2-definer-owner.md`  
**Additional Remediation Report:** `docs/security/phase1_additional_remediation_report.md`  
**Overall Gate Status:** **REMEDIATED IN CODE (incl. Findings A–C) — `PENDING HOST VALIDATION` (NOT production-ready yet)**

> **Status Legend**
> - `FIXED`: Code/SQL/config remediation implemented in repository.
> - `TESTED`: Static check executed in this authoring container (note: no `go`, `docker`, `psql`, `redis-cli`, `age`, `rustc`, or `flutter` binaries exist here).
> - `PENDING HOST VALIDATION`: Requires live Linux host execution (`go test -race`, Docker Compose, PostgreSQL 16, Redis 7, Caddy, `age`, Trivy, `govulncheck`).
> - `UNRESOLVED`: Known backlog/limitation intentionally outside the #1–#15 remediation scope.

---

## 1. Findings & Remediation Tracker

| # | Severity | Finding Summary | Key Files Modified / Created | Status |
|---|---|---|---|---|
| **1** | Critical | Direct `db.Pool` pre-auth queries bypassed/locked out under RLS | `migrations/0003_phase1_security_hardening.sql`, `internal/auth/service.go`, `internal/pairing/handler.go` | `FIXED`, `TESTED` (SQL static parity), `PENDING HOST VALIDATION` |
| **2** | High | Missing non-superuser `imai_app` role, `FORCE RLS`, and `REVOKE` on `audit_logs` | `migrations/0003_phase1_security_hardening.sql`, `deploy/postgres/03_roles_and_grants.sh`, `deploy/compose/docker-compose.yml`, `cmd/server/main.go`, `.env.example` | `FIXED`, `TESTED` (`42/42` FORCE RLS + `bash -n`), `PENDING HOST VALIDATION` |
| **3** | Critical | `audit_logs` hash-chain fork race, non-recursive redaction, silent errors | `internal/audit/service.go`, `internal/audit/service_test.go`, `migrations/0003_phase1_security_hardening.sql`, `cmd/server/main.go` | `FIXED`, `TESTED` (Go static scan), `PENDING HOST VALIDATION` |
| **4** | Critical | Broken initial MFA enrollment, silent overwrite, missing rate limit & replay protection | `internal/auth/token.go`, `internal/auth/service.go`, `internal/cache/redis.go`, `cmd/server/main.go`, `api/openapi.yaml` | `FIXED`, `TESTED` (OpenAPI route parity), `PENDING HOST VALIDATION` |
| **5** | High | `Refresh` TOCTOU race, missing user/device status checks, `ListSessions` MFA gap | `internal/auth/service.go`, `internal/auth/middleware.go` | `FIXED`, `TESTED` (Go static scan), `PENDING HOST VALIDATION` |
| **6** | High | `X-Real-IP` spoofing, sliding-reset rate limiter, login username timing oracle | `internal/httpx/response.go`, `internal/httpx/response_test.go`, `internal/cache/redis.go`, `internal/auth/service.go` | `FIXED`, `TESTED` (Go static scan), `PENDING HOST VALIDATION` |
| **7** | Critical | `CreateEmployee` custom-role escalation; `AssignUserRoles` last-owner/scope/session gaps | `internal/employees/handler.go`, `internal/rbac/handler.go`, `cmd/server/main.go` | `FIXED`, `TESTED` (Go static scan), `PENDING HOST VALIDATION` |
| **8** | High | RBAC middleware ignored `scope_type`/`scope_id` (`Principal.Permissions` flattened scopes) | `internal/auth/middleware.go`, `internal/auth/middleware_test.go` | `FIXED`, `TESTED` (zero stale refs), `PENDING HOST VALIDATION` |
| **9** | Critical | `/metrics` exposed through Caddy; public readiness leaked internal topology | `deploy/caddy/Caddyfile.vps`, `deploy/caddy/Caddyfile.lan`, `internal/health/handler.go`, `cmd/server/main.go`, `api/openapi.yaml` | `FIXED`, `TESTED` (static Caddy/route checks), `PENDING HOST VALIDATION` |
| **10** | Medium | `IMAI_CADDYFILE` placed on `api` in dev override; `Permissions-Policy` missing on LAN Caddy; MinIO root vs service-account note | `deploy/compose/docker-compose.dev.yml`, `deploy/compose/docker-compose.yml`, `deploy/caddy/Caddyfile.lan`, `.env.example` | `FIXED`, `TESTED` (static checks), `PENDING HOST VALIDATION` |
| **11** | High | Bootstrap silent partial failures, `imai-bootstrap` missing from image, `IMAI_SERVER_ID` SHA-1 fallback in prod | `cmd/bootstrap/main.go`, `cmd/server/main.go`, `deploy/docker/Dockerfile.api` | `FIXED`, `TESTED` (static checks), `PENDING HOST VALIDATION` |
| **12** | High | `/enrollments/accept` lacked rate limit, `max_devices_per_user` race, empty key package nil return | `internal/pairing/handler.go`, `cmd/server/main.go` | `FIXED`, `TESTED` (Go static scan), `PENDING HOST VALIDATION` |
| **13** | High | Backup OOM `os.ReadFile`, `DATABASE_URL` argv password leak, 1s filename collision, ignored `.sha256` error, no stale-job reconciler, unguarded `pg_restore --clean` | `internal/backups/handler.go`, `cmd/server/main.go`, `deploy/scripts/backup_encrypted.sh`, `deploy/scripts/restore_encrypted.sh` | `FIXED`, `TESTED` (`bash -n` + static scan), `PENDING HOST VALIDATION` |
| **14** | Medium | `Deactivate` didn't revoke `devices`; `CreateEmployee` ignored 0-row role insert | `internal/employees/handler.go` | `FIXED`, `TESTED` (Go static scan), `PENDING HOST VALIDATION` |
| **15** | Medium | `sessions.source_ip` not persisted; `must_change_password` had no endpoint; `organization/handler.go` `any` scan & missing policy validation | `migrations/0003_phase1_security_hardening.sql`, `internal/auth/service.go`, `internal/organization/handler.go`, `cmd/server/main.go`, `api/openapi.yaml` | `FIXED`, `TESTED` (OpenAPI route parity), `PENDING HOST VALIDATION` |
| **16** | Low | `backup_type: "objects"`/`"full"` returns `501`; `LICENSE` is summary notice; no SQL `down` migrations | `internal/backups/handler.go`, `LICENSE` | `UNRESOLVED` (documented backlog) |
| **17** | Low | `go.sum` missing; `'pending_phase0_suite'` placeholder; `LogNotifier` only; shell URL parser assumes unencoded creds | `services/api/go.mod`, `internal/pairing/handler.go`, `internal/alerts/notifier.go`, `deploy/scripts/*.sh` | `UNRESOLVED` (documented backlog / Phase 0 & 4 gates) |

---

## 2. Residual Risks (Honest Disclosure)
1. **Unverified runtime compilation & race behavior:** Static lexical checks cannot replace `go build`, `go vet`, `go test -race`, or live PostgreSQL/Redis execution.
2. **Phase 0 E2EE Hardware Gate still open:** OpenMLS + `flutter_rust_bridge` v2 + SQLCipher PoC has **not** yet been compiled or tested on physical Android/iOS devices. Phase 2 must remain paused until that gate passes.
3. **Host-level container & secret hygiene:** `docker compose config`, Trivy image scan, `govulncheck`, and separate MinIO bucket-scoped service account provisioning remain pending on the Linux deployment host.
4. **Destructive backup restore:** Operators must always restore into a clean staging database before passing `--confirm-destructive` on production targets.
5. **Single-process backup goroutine:** Although `ReconcileStaleJobs` marks interrupted jobs `failed` on restart, durable queued jobs (e.g., Redis/worker queue) are recommended if backup SLAs tighten later.

---

## 3. Linux Host Exit Gate Checklist (Before Approving Phase 2)
- [ ] Generate `go.sum` (`go mod tidy`), run `go vet ./...`, build `imai-api` and `imai-bootstrap`
- [ ] Pass `go test -race ./...`
- [ ] Validate Compose & Caddy YAML/config (`docker compose config`, `caddy validate`)
- [ ] Verify fresh DB init executes `0001` → `0002` → `0003` → `03_roles_and_grants.sh` with `imai_app` strictly `NOSUPERUSER NOBYPASSRLS`
- [ ] Pass all scenarios in `go test -tags=integration -v ./tests/...`
- [ ] Verify `UPDATE`/`DELETE`/`TRUNCATE` on `audit_logs` fails as `imai_app`
- [ ] Complete encrypted backup, checksum-tamper refusal, and clean-DB restore drill
- [ ] Confirm `0` exposed host ports for PostgreSQL, Redis, and MinIO from external scan
- [ ] Complete `govulncheck` and Trivy image scan with no unmitigated Critical/High findings
- [ ] Pass Phase 0 OpenMLS Android/iOS hardware PoC gate before starting Phase 2
