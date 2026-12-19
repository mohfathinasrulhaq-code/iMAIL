# ADR-017 — Fail-Closed Rate Limiting, Audit Hash-Chain v2 & Non-Superuser `SECURITY DEFINER` Ownership

- **Status:** Accepted (Phase 1 Additional Security Remediation — `PENDING HOST VALIDATION`)
- **Date:** 2026-12-18
- **Supersedes / Extends:** `ADR-016-phase1-security-hardening.md`
- **Scope:** Phase 1 — Server Foundation only (no Phase 2 features)

## Context
Follow-up security audit identified three hardening gaps in Phase 1:
1. **Finding A — Fail-open Redis rate limiting:** `AllowRateLimit` callers used `err == nil && !allowed`, allowing requests through on Redis outage/timeout; `pairing/handler.go` skipped limiting when `h.Redis == nil`; `ChangePassword`, `EnrollMFA` (re-auth path), and `Refresh` had no throttling.
2. **Finding B — Incomplete audit hash-chain binding:** `ComputeEntryHash` v1 omitted `id`, `actor_user_id`, `source_ip`, and a format version, used ambiguous `|` delimiters, lacked microsecond truncation to match PostgreSQL `TIMESTAMPTZ`, lacked a `VerifyChain` verifier, and had no signed external checkpoint interface.
3. **Finding C — Superuser-owned `SECURITY DEFINER` functions:** Pre-auth lookup functions in `0003_phase1_security_hardening.sql` were created by the admin/superuser role (`postgres`), used `search_path = pg_catalog, public`, and `imai_app` held unnecessary `EXECUTE` on `seed_organization_roles(UUID)`.

Additionally, review noted: backup `verified` DB-update failures left jobs stuck in `running`; Compose allowed `MINIO_ROOT_*` fallback from `S3_*`; `restore_encrypted.sh` relied on `sha256sum -c` without pinning the target basename/path; and `VerifyMFA` burned the challenge before validating TOTP/recovery codes and lacked a per-user rate limit independent of IP.

## Decisions

### 1. Fail-Closed Rate Limiting (Finding A)
- Define a narrow `cache.RateLimiter` interface (`AllowRateLimit(ctx, key, limit, window) (bool, int, error)`) so handlers fail closed and are unit-testable without live Redis.
- Guard `cache.Redis.AllowRateLimit` against `nil` receiver/client and enforce a 2-second internal context timeout if the caller context has no shorter deadline.
- Every sensitive auth/enrollment handler returns:
  - **HTTP `503 RATE_LIMITER_UNAVAILABLE`** if the limiter is `nil` or returns any error/timeout.
  - **HTTP `429 RATE_LIMITED`** (with `Retry-After`) if quota is exceeded.
- Apply across: `Login`, `Refresh`, `EnrollMFA` (when MFA already enabled and verifying `current_password`), `ConfirmMFAEnrollment`, `VerifyMFA` (both **per-user** and **per-user+IP**), `ChangePassword`, and `AcceptEnrollment`.
- Preserve single-use burn-on-attempt semantics in `VerifyMFA`: consuming the challenge JTI before TOTP verification prevents online guessing against a single stolen challenge token (trade-off: one typo requires re-authenticating at `/auth/login`).

### 2. Canonical Audit Hash-Chain v2 & External Signed Checkpoint (Finding B)
- Introduce additive migration `0004_phase1_audit_and_definer_hardening.sql` adding `audit_logs.hash_version SMALLINT NOT NULL DEFAULT 1` (`1` = legacy v1, `2` = canonical v2). Do **not** alter `0001`, `0002`, or `0003`.
- Pre-allocate `audit_logs.id` (`uuid.New()`) in Go and truncate `occurred_at` to **UTC microsecond precision** (`time.Now().UTC().Truncate(time.Microsecond)`) before hashing so PostgreSQL `TIMESTAMPTZ` round-trips identically.
- Canonical v2 hash payload (`imai-audit-v2`) uses deterministic Go struct JSON marshaling (sorted metadata keys via `encoding/json`) binding: `version`, `organization_id`, `chain_seq`, `id`, `actor_user_id`, `action`, `resource_type`, `resource_id`, `outcome`, `source_ip`, `metadata`, and `occurred_at` (`RFC3339Nano` UTC).
- Retain `ComputeLegacyV1EntryHash` solely for read-only verification compatibility of historical `hash_version = 1` rows. **Never** claim v1 or `chain_seq IS NULL` legacy rows are verified under v2.
- Provide `VerifyEntries(entries []ChainRecord)` and `VerifyChain(ctx, orgID)` checking genesis (`chain_seq == 1 && prev_hash == nil`), contiguous monotonic sequence (no gaps/reordering), `prev_hash` linkage, and per-record `entry_hash` (`v1` vs `v2`), explicitly counting `LegacyNullSeqCount`.
- Provide Ed25519 `CheckpointSigner` / `VerifyCheckpoint` signing `{format, organization_id, chain_seq, entry_hash_hex, signed_at}` so chain heads can be anchored outside PostgreSQL (e.g., append-only log, SIEM, or WORM bucket).
- **Honest security statement:** A hash chain stored only inside PostgreSQL is **tamper-evident**, NOT immutable against a compromised superuser or host disk. External checkpoint storage is **NOT yet wired to an off-server sink in Phase 1** (documented operational gap pending Phase 1 host deployment / Phase 4 monitoring).

### 3. Dedicated Non-Superuser `imai_lookup_owner` (Finding C)
- Create `NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` role `imai_lookup_owner` in `0004_phase1_audit_and_definer_hardening.sql`.
- Lock all 4 pre-auth lookup functions to `SET search_path = pg_catalog` with fully schema-qualified identifiers (`pg_catalog.lower`, `public.<table_name>`).
- Grant `imai_lookup_owner` column-level `SELECT` **only** on the exact columns returned/filtered by the 4 lookup functions.
- Add explicit `FOR SELECT TO imai_lookup_owner USING (true)` RLS policies **only** on the 4 RLS-enabled tables read pre-auth: `users`, `sessions`, `devices`, and `enrollment_tokens` (`organizations` has no RLS enabled in `0001`).
- Transfer ownership via `ALTER FUNCTION ... OWNER TO imai_lookup_owner`, keeping `REVOKE ALL ... FROM PUBLIC`.
- Revoke `EXECUTE` on `public.seed_organization_roles(UUID)` from `PUBLIC` and `imai_app` (invoked only by one-time `cmd/bootstrap` running as schema owner).
- Provide `deploy/postgres/verify_security_definer_and_rls.sql` to audit `pg_proc`, `pg_roles`, `pg_policies`, and live cross-organization isolation under `SET LOCAL ROLE imai_app`.

### 4. Additional Operational Safeguards
- **Backup DB-update failure:** Retry/fallback to `status = 'failed'`, `safe_error_code = 'VERIFY_DB_UPDATE_FAILED'` (with alert) instead of leaving jobs stuck in `running`.
- **MinIO least privilege:** Remove `${MINIO_ROOT_*:-${S3_*}}` fallback in `docker-compose.yml`, and fail closed in `config.Load()` in production if `S3_ACCESS_KEY` matches `MINIO_ROOT_USER`.
- **Restore checksum pinning:** `restore_encrypted.sh` parses `.sha256` strictly (single line, 64 lowercase hex chars, basename strictly equals `basename "$ENC_FILE"`) and compares directly to `sha256sum "$ENC_FILE"`.

## Consequences
- Redis outages intentionally block authentication, MFA, refresh, password change, and enrollment (`503`). Operational monitoring must track `/api/v1/admin/health` and Redis AOF persistence.
- Operators must configure distinct `MINIO_ROOT_USER`/`MINIO_ROOT_PASSWORD` and bucket-scoped `S3_ACCESS_KEY`/`S3_SECRET_KEY` credentials in production.
- External storage/replication for Ed25519 audit checkpoints remains an explicit operational task before claiming tamper resistance against DB administrators.
- All runtime PostgreSQL/Redis/Docker/`go test -race` checks remain `PENDING HOST VALIDATION`.
