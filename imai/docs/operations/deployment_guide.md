# Deployment Guide — Home Server (LAN / WireGuard) & VPS (Public Domain)

> **Critical Security Rule:** PostgreSQL (`5432`), Redis (`6379`), and MinIO (`9000`/`9001`) stay strictly inside the Docker `imai_internal` network (`internal: true`). **NEVER expose them to the LAN or internet.**

---

## Common Preparation (Both Profiles)

1. Install Docker Engine + Compose v2 + `openssl` + `age` on Debian/Ubuntu Linux.
2. Clone repository and generate secrets:
   ```bash
   cd imai
   ./deploy/scripts/generate_secrets.sh ./secrets
   ```
3. **Immediately move `./secrets/backup_age_OFFSERVER.key` OFF this server** (into an offline vault / password manager). Leave only `backup_age.pub` on the server.
4. Copy `.env.example` → `.env` and populate **strong random passwords** (no `CHANGE_ME` values — API refuses to start in production if placeholders remain).
5. Ensure PostgreSQL runtime user `imai_app` is created as a **non-superuser** and execute:
   ```sql
   REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM imai_app;
   GRANT SELECT, INSERT ON audit_logs TO imai_app;
   ```

---

## Profile A: Home Server (LAN — NO Public Domain)

Use **either** Option A1 (Caddy Internal CA) or Option A2 (WireGuard VPN — **recommended** for remote access). **NEVER disable TLS certificate verification on mobile devices.**

### Option A1: Internal CA (`Caddyfile.lan`)
1. In `.env`:
   ```env
   IMAI_DOMAIN=imai.corp.local
   IMAI_CADDYFILE=Caddyfile.lan
   IMAI_LAN_BASE_URL=https://imai.corp.local
   ```
2. Add a local DNS record (router / Pi-hole / AdGuard Home / `/etc/hosts`) mapping `imai.corp.local` → Home Server LAN IP.
3. Start stack:
   ```bash
   docker compose -f deploy/compose/docker-compose.yml up -d --build
   ```
4. Export Caddy's **public** Root CA certificate (NEVER export `root.key`!):
   ```bash
   docker compose -f deploy/compose/docker-compose.yml cp \
     caddy:/data/caddy/pki/authorities/local/root.crt ./imai-local-root-ca.crt
   ```
5. Install `imai-local-root-ca.crt` as a trusted CA on managed Android/iOS devices (or via MDM). Mobile clients verify **both** the TLS chain against this trusted CA **and** the pinned Ed25519 identity fingerprint from the QR pairing code.

### Option A2: WireGuard VPN-First (Recommended Remote Access)
1. Bind Caddy ports exclusively to the WireGuard interface IP in `.env`:
   ```env
   IMAI_HTTP_BIND=10.8.0.1
   IMAI_HTTPS_BIND=10.8.0.1
   IMAI_REMOTE_BASE_URL=https://imai.corp.local
   ```
2. Employees connect through WireGuard first, eliminating any public port forwarding or router exposure on the Home Server.

---

## Profile B: VPS with Public Domain (`Caddyfile.vps`)

1. Point DNS `A`/`AAAA` record (e.g., `imai.example.com`) to your VPS IP.
2. Open **only** TCP `80`, `443` (and SSH on restricted key-only access) in UFW/firewall. Block `5432`, `6379`, `9000`, `9001`, `8080`.
3. In `.env`:
   ```env
   IMAI_ENV=production
   IMAI_DOMAIN=imai.example.com
   IMAI_CADDYFILE=Caddyfile.vps
   ACME_EMAIL=security@example.com
   IMAI_REMOTE_BASE_URL=https://imai.example.com
   ```
4. Start stack:
   ```bash
   docker compose -f deploy/compose/docker-compose.yml up -d --build
   ```
   Caddy provisions and auto-renews Let's Encrypt TLS certificates without breaking mobile server identity pinning (which pins the long-lived Ed25519 key, not the leaf TLS cert).

---

## First-Run Bootstrap (Both Profiles)
```bash
BOOTSTRAP_ORG_NAME="Acme Corp" \
BOOTSTRAP_OWNER_USERNAME="owner" \
BOOTSTRAP_OWNER_PASSWORD="REPLACE_WITH_STRONG_UNIQUE_PASSWORD" \
docker compose -f deploy/compose/docker-compose.yml exec api /bin/sh -c 'echo "Run cmd/bootstrap binary or go run ./cmd/bootstrap from host pointing to internal network"'
```
Verify:
- `curl -fsS https://<IMAI_DOMAIN>/api/v1/server/health`
- `curl -fsS https://<IMAI_DOMAIN>/.well-known/imai-server`
- Immediately log in as `owner`, enroll **TOTP MFA** (`/api/v1/auth/mfa/enroll`), and verify (`/api/v1/auth/mfa/verify`).
