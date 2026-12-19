#!/usr/bin/env bash
# Generates local cryptographic keys for Docker Secrets (NEVER commit secrets/ to Git).
# Requires: openssl, age-keygen (from `age` package)
set -euo pipefail

SECRETS_DIR="${1:-imai/secrets}"
mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR"

gen_hex_secret() {
  local file="$SECRETS_DIR/$1"
  if [[ ! -f "$file" ]]; then
    openssl rand -hex 32 > "$file"
    chmod 600 "$file"
    echo "Generated $file"
  else
    echo "Skipped existing $file"
  fi
}

gen_ed25519_seed() {
  local file="$SECRETS_DIR/$1"
  if [[ ! -f "$file" ]]; then
    # 32-byte raw Ed25519 seed encoded as hex (parsed by Go ed25519.NewKeyFromSeed)
    openssl rand -hex 32 > "$file"
    chmod 600 "$file"
    echo "Generated Ed25519 seed $file"
  else
    echo "Skipped existing $file"
  fi
}

gen_ed25519_seed "imai_server_ed25519.key"
gen_ed25519_seed "imai_jwt_ed25519.key"
gen_hex_secret   "imai_master_kek.key"
gen_hex_secret   "imai_attendance_pepper.key"

if [[ ! -f "$SECRETS_DIR/backup_age.pub" ]]; then
  if command -v age-keygen >/dev/null 2>&1; then
    age-keygen -o "$SECRETS_DIR/backup_age_OFFSERVER.key"
    chmod 600 "$SECRETS_DIR/backup_age_OFFSERVER.key"
    age-keygen -y "$SECRETS_DIR/backup_age_OFFSERVER.key" > "$SECRETS_DIR/backup_age.pub"
    chmod 644 "$SECRETS_DIR/backup_age.pub"
    echo ""
    echo "CRITICAL: Move $SECRETS_DIR/backup_age_OFFSERVER.key OFF THIS SERVER (password manager / encrypted vault)."
    echo "Keep only backup_age.pub on the server so backups can be encrypted without exposing the decryption key."
  else
    echo "WARNING: age-keygen not installed. Install 'age' to generate backup encryption keys."
  fi
fi
