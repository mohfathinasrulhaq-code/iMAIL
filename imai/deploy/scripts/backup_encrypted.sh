#!/usr/bin/env bash
# Encrypted PostgreSQL + Config Backup Script using `age` (ADR-012)
# Passes DB credentials via PGPASSWORD env (never in argv), verifies SHA-256 checksum
# immediately after creation, and never deletes source data.
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL required}"
: "${AGE_RECIPIENT_FILE:?AGE_RECIPIENT_FILE required}"
BACKUP_DIR="${BACKUP_DIR:-/var/lib/imai/backups}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_BASE="${BACKUP_DIR}/imai_full_${TIMESTAMP}_$$"
TMP_TAR="${OUT_BASE}.tar.gz"
ENC_FILE="${OUT_BASE}.tar.gz.age"
SHA_FILE="${ENC_FILE}.sha256"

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

parse_pg_url "$DATABASE_URL"

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "[1/4] Dumping PostgreSQL database..."
pg_dump --format=custom --no-owner --no-privileges > "$WORK_DIR/database.dump"

echo "[2/4] Archiving dump + manifest metadata (zero raw secrets)..."
cat > "$WORK_DIR/manifest.json" <<EOF
{
  "created_at": "${TIMESTAMP}",
  "backup_type": "database_and_manifest",
  "encrypted_with": "age"
}
EOF
tar -czf "$TMP_TAR" -C "$WORK_DIR" .

echo "[3/4] Encrypting backup with off-server age public key..."
age -R "$AGE_RECIPIENT_FILE" -o "$ENC_FILE" "$TMP_TAR"
rm -f "$TMP_TAR"

echo "[4/4] Computing and verifying SHA-256 integrity checksum..."
sha256sum "$ENC_FILE" > "$SHA_FILE"
sha256sum -c "$SHA_FILE"

SIZE_BYTES="$(wc -c < "$ENC_FILE")"
echo "BACKUP_OK file=${ENC_FILE} size_bytes=${SIZE_BYTES} sha256=$(awk '{print $1}' "$SHA_FILE")"
