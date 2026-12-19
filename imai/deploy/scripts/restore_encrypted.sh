#!/usr/bin/env bash
# Verified Restore Script for iMAI Encrypted Backups (ADR-012)
# Refuses to restore if checksum verification fails.
# Requires explicit --confirm-destructive flag before running pg_restore --clean --if-exists.
set -euo pipefail

CONFIRM_DESTRUCTIVE=0
ARGS=()
for arg in "$@"; do
  if [[ "$arg" == "--confirm-destructive" ]]; then
    CONFIRM_DESTRUCTIVE=1
  else
    ARGS+=("$arg")
  fi
done

if [[ ${#ARGS[@]} -lt 3 ]]; then
  echo "Usage: $0 [--confirm-destructive] <backup.tar.gz.age> <age_identity_key_file> <target_database_url>"
  exit 1
fi

ENC_FILE="${ARGS[0]}"
AGE_KEY_FILE="${ARGS[1]}"
TARGET_DB_URL="${ARGS[2]}"
SHA_FILE="${ENC_FILE}.sha256"

if [[ "$CONFIRM_DESTRUCTIVE" -ne 1 ]]; then
  echo "ERROR: Refusing destructive pg_restore (--clean --if-exists) without explicit --confirm-destructive flag."
  echo "Restore to a clean staging database first to verify integrity."
  exit 3
fi

if [[ ! -f "$ENC_FILE" ]]; then
  echo "ERROR: Backup file not found: ${ENC_FILE}"
  exit 2
fi

if [[ -f "$SHA_FILE" ]]; then
  echo "[1/4] Verifying pinned SHA-256 checksum for ${ENC_FILE}..."
  LINE_COUNT="$(awk 'END{print NR}' "$SHA_FILE")"
  if [[ "$LINE_COUNT" -ne 1 ]]; then
    echo "ERROR: Checksum file ${SHA_FILE} must contain exactly 1 line (found ${LINE_COUNT})."
    exit 2
  fi
  EXPECTED_HASH="$(awk '{print $1}' "$SHA_FILE")"
  RECORDED_NAME="$(awk '{print $2}' "$SHA_FILE")"
  RECORDED_NAME="${RECORDED_NAME#\*}"
  TARGET_BASE="$(basename "$ENC_FILE")"
  if [[ ! "$EXPECTED_HASH" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: Invalid SHA-256 digest format in ${SHA_FILE}."
    exit 2
  fi
  if [[ "$RECORDED_NAME" != "$TARGET_BASE" ]]; then
    echo "ERROR: Checksum filename mismatch (recorded='${RECORDED_NAME}', expected='${TARGET_BASE}')."
    exit 2
  fi
  ACTUAL_HASH="$(sha256sum "$ENC_FILE" | awk '{print $1}')"
  if [[ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]]; then
    echo "ERROR: SHA-256 digest mismatch for ${ENC_FILE}."
    exit 2
  fi
  echo "CHECKSUM_OK sha256=${ACTUAL_HASH} file=${TARGET_BASE}"
else
  echo "ERROR: Missing checksum file ${SHA_FILE}; refusing unverified restore."
  exit 2
fi

# Parse postgres://user:pass@host:port/db?params into PG* env vars without leaking password into argv.
parse_pg_url() {
  local raw="$1"
  raw="${raw#postgres://}"
  raw="${raw#postgresql://}"
  local query=""
  if [[ "$raw" == *"?"* ]]; then
    query="${raw#*\?}"
    raw="${raw%%\?*}"
  fi
  local auth="${raw%%@*}"
  local hostdb="${raw#*@}"
  local user="${auth%%:*}"
  local pass=""
  if [[ "$auth" == *":"* ]]; then
    pass="${auth#*:}"
  fi
  local hostport="${hostdb%%/*}"
  local dbname="${hostdb#*/}"
  local host="${hostport%%:*}"
  local port="5432"
  if [[ "$hostport" == *":"* ]]; then
    port="${hostport#*:}"
  fi
  export PGUSER="$user"
  export PGPASSWORD="$pass"
  export PGHOST="$host"
  export PGPORT="$port"
  export PGDATABASE="$dbname"
  if [[ "$query" == *"sslmode="* ]]; then
    local mode="${query#*sslmode=}"
    export PGSSLMODE="${mode%%&*}"
  fi
}

parse_pg_url "$TARGET_DB_URL"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "[2/4] Decrypting backup archive with age identity key..."
age -d -i "$AGE_KEY_FILE" -o "$WORK_DIR/backup.tar.gz" "$ENC_FILE"
tar -xzf "$WORK_DIR/backup.tar.gz" -C "$WORK_DIR"

echo "[3/4] Restoring PostgreSQL custom dump into target database..."
pg_restore --clean --if-exists --no-owner --no-privileges -d "$PGDATABASE" "$WORK_DIR/database.dump"

echo "[4/4] Smoke-verifying restored schema..."
psql -v ON_ERROR_STOP=1 -c "SELECT count(*) AS organizations FROM organizations; SELECT count(*) AS permissions FROM permissions;"
echo "RESTORE_OK"
