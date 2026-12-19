# iMAI — Phase 1 Additional Security Remediation Report (Findings A–C)

**Date:** 2026-12-18  
**Scope:** Phase 1 — Server Foundation ONLY (**NO Phase 2 features**)  
**ADR Reference:** `docs/decisions/ADR-017-ratelimit-failclosed-audit-v2-definer-owner.md`  
**Checkpoints Preserved:**
- `.checkpoints/imai_pre_remediation_phase1.tar.gz` (untouched)
- `.checkpoints/imai_pre_additional_remediation_abc.tar.gz` (new pre-A–C checkpoint)  
**Migrations Untouched:** `0001_init_hardened.sql`, `0002_phase1_rbac_seed.sql`, `0003_phase1_security_hardening.sql`  
**New Additive Migration:** `0004_phase1_audit_and_definer_hardening.sql`  
**Production Readiness:** **NOT production-ready yet (`PENDING HOST VALIDATION`)**

---

## 1. Remediation Summary

| Item | Finding | Implementation | Status |
|---|---|---|---|
| **A** | Redis rate limiting fail-open (`err == nil && !allowed`), nil Redis bypass on enrollment, missing throttling on `Refresh`, `ChangePassword`, `EnrollMFA` re-auth | Added `cache.RateLimiter` interface, nil-client guards + 2s bounded timeout (`internal/cache/redis.go`), fail-closed `checkRateLimit` returning HTTP `503 RATE_LIMITER_UNAVAILABLE` on nil/error/timeout and HTTP `429` + `Retry-After` on quota exceeded across `Login`, `Refresh`, `EnrollMFA` (re-auth), `ConfirmMFAEnrollment`, `VerifyMFA` (per-user AND per-user+IP), `ChangePassword`, `CreatePairing`, and `AcceptEnrollment`. Distinguished Redis outage (`503`) from replay/expired (`401`) on `ConsumeMFAChallenge`. | `FIXED`, `TESTED` (static), `PENDING HOST VALIDATION` |
| **B** | Incomplete `audit_logs` hash chain (missing version, record `id`, `actor_user_id`, `source_ip`, delimiter collision, nanosecond/microsecond mismatch, no `VerifyChain`, no external checkpoint) | Added `audit_logs.hash_version` (`1` legacy / `2` canonical) via `0004`. Implemented canonical JSON `imai-audit-v2` hashing binding all required fields with UTC microsecond truncation, pre-allocated `id`, JSONB-stable key sorting, `VerifyEntries` / `VerifyChain` (detecting all 8 tamper modes + counting legacy `v1` and `chain_seq IS NULL` separately without claiming v2 verification), and Ed25519 `SignCheckpoint` / `VerifyCheckpoint` + optional `CheckpointSink`. | `FIXED`, `TESTED` (static), `PENDING HOST VALIDATION` |
| **C** | Superuser-owned `SECURITY DEFINER` lookup functions, `search_path = pg_catalog, public`, unnecessary `EXECUTE` on `seed_organization_roles` for `imai_app` | Created dedicated `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT` role `imai_lookup_owner` in `0004`, column-level minimal `SELECT` grants, narrow `FOR SELECT TO imai_lookup_owner USING (true)` RLS policies only on `users`/`sessions`/`devices`/`enrollment_tokens`, locked `SET search_path = pg_catalog` with full schema qualification, transferred ownership via `ALTER FUNCTION ... OWNER TO imai_lookup_owner`, revoked `EXECUTE seed_organization_roles(UUID)` from `PUBLIC` and `imai_app`, synced `03_roles_and_grants.sh`, and added `verify_security_definer_and_rls.sql`. | `FIXED`, `TESTED` (static), `PENDING HOST VALIDATION` |
| **R1** | Backup job stuck in `running` if final `verified` DB update fails | `internal/backups/handler.go` falls back to `status = 'failed', safe_error_code = 'VERIFY_DB_UPDATE_FAILED', completed_at = now()` while preserving the encrypted artifact + sidecar on disk and alerting. | `FIXED`, `TESTED` (static), `PENDING HOST VALIDATION` |
| **R2** | MinIO root credential fallback in Compose / API config | Removed `${MINIO_ROOT_*:-${S3_*}}` fallback in `docker-compose.yml`; updated `.env.example`; `config.Load()` now refuses to start in production if `S3_ACCESS_KEY`/`S3_SECRET_KEY` matches `MINIO_ROOT_USER`/`MINIO_ROOT_PASSWORD`. | `FIXED`, `TESTED` (static), `PENDING HOST VALIDATION` |
| **R3** | Legacy `audit_logs` rows with `chain_seq IS NULL` | Explicitly counted in `VerificationReport.LegacyNullSeqCount` and flagged `HasLegacyRows = true`; never claimed as v2-verified. | `FIXED`, `TESTED` (static), `PENDING HOST VALIDATION` |
| **R4** | MFA challenge burn-on-attempt & IP-rotation brute force | Documented single-use burn-on-attempt trade-off (prevents online guessing on stolen challenge; typo requires re-login); added per-`userID` rate limit (`10/5m`) in addition to per-`userID+IP` (`5/5m`); returned `503` on Redis `ConsumeMFAChallenge` outage. | `FIXED`, `TESTED` (static), `PENDING HOST VALIDATION` |
| **R5** | Restore checksum relied on bare `sha256sum -c` trusting sidecar path | `restore_encrypted.sh` enforces single-line `.sha256` (`awk 'END{print NR}'`), strict 64-hex digest, exact `basename "$ENC_FILE"` match, and direct comparison against `sha256sum "$ENC_FILE"`. | `FIXED`, `TESTED` (`bash -n`), `PENDING HOST VALIDATION` |

---

## 2. Modified & Created Files
- **New:** `migrations/0004_phase1_audit_and_definer_hardening.sql`, `deploy/postgres/verify_security_definer_and_rls.sql`, `internal/cache/redis_test.go`, `internal/auth/ratelimit_test.go`, `internal/pairing/handler_test.go`, `docs/decisions/ADR-017-ratelimit-failclosed-audit-v2-definer-owner.md`, `docs/security/phase1_additional_remediation_report.md`
- **Modified:** `internal/cache/redis.go`, `internal/auth/service.go`, `internal/pairing/handler.go`, `internal/audit/service.go`, `internal/audit/service_test.go`, `internal/backups/handler.go`, `internal/config/config.go`, `deploy/postgres/03_roles_and_grants.sh`, `deploy/compose/docker-compose.yml`, `deploy/scripts/restore_encrypted.sh`, `.env.example`, `api/openapi.yaml`, `tests/integration_security_test.go`, `docs/security/phase1_final_audit_report.md`, `docs/operations/phase1_completion_report.md`

---

## 3. Honest Disclosures & Remaining Gaps
1. **External audit checkpoint sink NOT yet active:** `audit.Service.CheckpointSink` and `CheckpointKey` are implemented as interfaces/helpers, but no off-server WORM/SIEM storage sink is wired in Phase 1 yet. Until external checkpoints are persisted off-host, audit logs inside PostgreSQL remain **tamper-evident, NOT immutable** against a compromised DB superuser or host disk.
2. **No runtime tests executed here:** Container lacks `go`, `docker`, `psql`, `redis-cli`, `age`, `rustc`, `flutter`, and PyYAML. Only `bash -n` and Python lexical/invariant checks were run.
3. **Phase 0 E2EE Hardware Gate remains open:** OpenMLS + SQLCipher on physical Android/iOS must pass before starting Phase 2.

---

## 4. `PENDING HOST VALIDATION` Checklist
1. `go mod tidy`, `go vet ./...`, `go build ./cmd/server ./cmd/bootstrap`
2. `go test -race ./...` (including new `cache`, `auth/ratelimit`, `pairing`, and 8-scenario `audit` tests)
3. `docker compose -f deploy/compose/docker-compose.yml config` and fresh init running `0001` → `0002` → `0003` → `0004` → `05_roles_and_grants.sh`
4. Run `psql -v ON_ERROR_STOP=1 -U postgres -d imai -f deploy/postgres/verify_security_definer_and_rls.sql` verifying `imai_lookup_owner` (`rolsuper=false`, `rolbypassrls=false`, `rolcanlogin=false`), `search_path=pg_catalog`, `app_seed_exec_MUST_BE_FALSE=false`, and `RLS_CROSS_ORG_ISOLATION_OK`
5. Stop Redis on staging host and confirm HTTP `503 RATE_LIMITER_UNAVAILABLE` on `/auth/login`, `/auth/refresh`, `/auth/mfa/verify`, `/enrollments/accept`
6. Run concurrent audit appends + `VerifyChain()` expecting `Valid=true`, contiguous `chain_seq`, zero forks
7. Verify MinIO rejects startup if `S3_ACCESS_KEY == MINIO_ROOT_USER` in production
8. Test `restore_encrypted.sh` rejects tampered hash, renamed/path-traversal sidecar filename, multi-line `.sha256`, and missing `--confirm-destructive`
9. `govulncheck`, Trivy container scan, and full `go test -tags=integration -v ./tests/...`
