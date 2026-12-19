# Encrypted Backup & Bare-Server Restore Guide (Phase 1)

> **Policy:** No automatic chat retention purge is active in Phase 1. Backup integrity & restore drills must be verified before enabling Phase 2 auto-archiving/purging.

## 1. What Gets Backed Up
| Layer | Tool / Mechanism | Phase 1 Status |
|---|---|---|
| PostgreSQL database | `pg_dump --format=custom` piped directly into `age` (zero plaintext dump on disk) | **Implemented** (`POST /api/v1/backups` + `backup_encrypted.sh`) |
| Manifest & checksum | SHA-256 `.sha256` sidecar file recorded in `backup_jobs.checksum_sha256` | **Implemented** |
| Secrets / Docker secret files | Back up separately into offline password manager / encrypted vault | Manual operator custody |
| MinIO / S3 object buckets | External `mc mirror` / `restic` to off-server encrypted repository | **Documented (not yet automated inside Go API — returns `501` honestly)** |

## 2. Running a Verified Encrypted Backup
Via API (requires `backups.manage` + MFA):
```bash
POST /api/v1/backups { "backup_type": "database" }
GET  /api/v1/backups/{id}/status
```
Or via scheduled host cron (`deploy/scripts/backup_encrypted.sh`):
```bash
DATABASE_URL="postgres://..." \
AGE_RECIPIENT_FILE="./secrets/backup_age.pub" \
BACKUP_DIR="/var/lib/imai/backups" \
./deploy/scripts/backup_encrypted.sh
```
Copy `*.age` and `*.sha256` **off-server** (e.g., encrypted S3 bucket or removable drive) immediately after creation.

## 3. Bare-Server Restore Procedure
1. Provision fresh Linux host, install Docker Compose, `age`, and `postgresql-client`.
2. Restore Docker secret files (`server_ed25519_key`, `jwt_ed25519_key`, `master_kek`, `attendance_pepper`) from your offline vault. *(Preserving `server_ed25519_key` keeps mobile pairing fingerprints valid!)*
3. Start PostgreSQL container only and create a clean database.
4. Retrieve `backup_age_OFFSERVER.key` from offline vault and run:
   ```bash
   ./deploy/scripts/restore_encrypted.sh \
     /path/to/imai_full_YYYYMMDD.tar.gz.age \
     /secure/backup_age_OFFSERVER.key \
     "postgres://postgres:<pass>@127.0.0.1:5432/imai"
   ```
5. The script **refuses to restore** if `.sha256` verification fails, decrypts to a temporary directory cleaned on exit, runs `pg_restore`, and verifies table row counts.
6. Remove `backup_age_OFFSERVER.key` from the host again after restore completes.
7. Bring up the full stack and verify `/api/v1/server/health`, `/api/v1/server/readiness`, and `/.well-known/imai-server`.
