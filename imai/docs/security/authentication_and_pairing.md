# Authentication, MFA & Server Pairing Guide (Phase 1)

## 1. Server Identity & Pairing Flow (No IP-Only Trust)
1. Admin (`users.manage` + MFA) calls **`POST /api/v1/server/pairing`** with `intended_employee_id` and `token_purpose` (`initial_enroll` or `add_device`).
2. Server returns a short-lived (`60–900s`, default `600s`) single-use token inside an `imai://pair?...` QR URI containing:
   - `server_id`, `org_id`, `fp` (SHA-256 fingerprint of server's long-lived **Ed25519** public key), `lan`, `remote`, `token`.
   - **Zero permanent credentials** ever appear in the QR code.
3. Mobile client fetches **`GET /.well-known/imai-server`** (or `/api/v1/server/info`), validates TLS certificate **AND** verifies the Ed25519 descriptor signature matches the QR `fp`.
4. Mobile client calls **`POST /api/v1/enrollments/accept`** consuming the one-time token atomically, registering `device_public_key` + `mls_signature_key` + optional initial MLS `KeyPackage`s (enforcing `max_devices_per_user`, default `2`).

## 2. Authentication Lifecycle
- **Public registration is disabled** (`POST /auth/register` does not exist).
- **Argon2id** hashing (`m=64 MiB, t=3, p=1`, key `32 B`, concurrency semaphore cap protects Home Server RAM).
- **Rate Limiting & Lockout:** Redis fixed-window throttle (`10/min` per IP+username) + DB lockout (`15 min` after `5` consecutive failures).
- **Access Tokens:** EdDSA (Ed25519) JWT, default TTL `15 min`, carrying `org_id`, `sid`, `did`, `mfa`, `roles`. Every protected request verifies active session + user status in PostgreSQL.
- **Refresh Tokens:** 256-bit opaque random values stored as SHA-256 hashes only (`sessions.refresh_token_hash`), rotated on every `/auth/refresh`. Reusing an already-revoked refresh token **immediately revokes the entire `token_family_id`**.
- **MFA (TOTP + Recovery Codes):**
  - **Mandatory** for `owner` and `manager` roles (`RequireMFAPrivileged=true`).
  - TOTP secrets encrypted at rest with AES-256-GCM under Docker Secret `master_kek`.
  - 10 single-use recovery codes stored as SHA-256 hashes.
- **Session & Device Revocation:**
  - `GET /api/v1/auth/sessions` & `DELETE /api/v1/auth/sessions/{id}`
  - `DELETE /api/v1/me/devices/{id}` revokes device sessions AND marks affected `chat_groups.removal_pending = true` for Phase 2 MLS leaf removal.
  - Revocations publish to Redis channel `imai:ctrl:session_revoked` (consumed by Phase 2 WebSocket hub).
