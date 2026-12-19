# Security Threat Model — iMAI (Phase 0)

## Trust Boundaries

1. **Client Device Boundary:** Flutter UI (untrusted for key custody) ↔ Rust Crypto Core + SQLCipher (key custody boundary) ↔ OS Keystore/Keychain (hardware-backed where supported).
2. **Network Boundary:** Mobile ↔ Caddy Reverse Proxy over LAN / WireGuard VPN / Public HTTPS (TLS 1.3 + Ed25519 Server Identity pin).
3. **Host Boundary:** Caddy ↔ Go API ↔ Internal Docker Network (PostgreSQL, Redis, MinIO, LiveKit — zero host-exposed public ports).
4. **External Outbound Boundary:** Go API → FCM/APNs, Google Sheets, AI Providers, Telegram, Official WhatsApp Cloud API (server-side secrets only).

## STRIDE Threat Matrix

| ID | Threat | Category | Primary Mitigation | Verification Gate |
|---|---|---|---|---|
| T-01 | Malicious/compromised DB operator reads chat messages | Info Disclosure | Client-side OpenMLS E2EE; DB/logs/WS/push contain zero plaintext | Inspect DB dump, logs, WS frames in Phase 2 |
| T-02 | Suspended/removed employee reads future messages | Info Disclosure | Instant token/WSS revocation + `removal_pending` epoch gate + MLS `Remove` Commit | Phase 0 test `removed_member_cannot_decrypt_next_epoch` + Phase 2 API test |
| T-03 | Concurrent Commits fork MLS group state | Integrity / DoS | `UNIQUE (group_id, epoch)` CAS index + `409 EPOCH_CONFLICT` rebase | Phase 0 concurrency test + Phase 2 DB test |
| T-04 | Cross-org reference or horizontal/vertical IDOR | Elevation | Composite `(organization_id, id)` FKs + Postgres RLS + server-side scoped RBAC | Phase 1 privilege-escalation test suite |
| T-05 | Rogue LAN server / MITM / fake IP pairing | Spoofing | TLS 1.3 + QR-pinned Ed25519 server identity manifest verification | Phase 1 mismatch rejection test |
| T-06 | Credential stuffing / refresh token theft | Spoofing | Argon2id + concurrency cap + mandatory privileged MFA + refresh family reuse revoke | Phase 1 auth/MFA/replay tests |
| T-07 | Failed archive job destroys messages or attachments | Tampering / Loss | Fail-closed archive verification + no `ON DELETE CASCADE` on `message_attachments` | Phase 2 injected-failure archive test |
| T-08 | 750 MB upload DoS / truncated chunk / malware | DoS / Tampering | Streaming AEAD with chunk index + `is_final` AAD; org quota; orphan GC; safe viewer | Phase 0 750 MB RSS & tampering test |
| T-09 | Fake GPS / reused attendance code / recycled selfie | Repudiation | Single-use shift-scoped code (`≤24h`), server timestamp, geofence, anomaly flags + human review | Phase 3 edge-case suite |
| T-10 | AI key leakage or automatic reading of E2EE chats | Info Disclosure | Write-only masked server secrets; explicit user consent handoff; tool allowlist; USD cap | Phase 4 AI gateway audit tests |
| T-11 | Backup theft or secret exposure in logs | Info Disclosure | Off-server `age`/`restic` key; log redaction; `audit_logs` hash chain | Phase 5 restore drill & log scan |
| T-12 | Personal DM / 1:1 call policy bypass | Policy Bypass | Zero DM or 1:1 call routes exist in DB, OpenAPI, or LiveKit token issuer | Phase 2/4 negative route tests |

## Explicit Non-Claims & Residual Risks

- **Compromised Endpoint:** If an employee phone is rooted, malware-infected, or unlocked, decrypted plaintext and local SQLCipher data may be exposed.
- **Analog Hole:** Screenshots, photos, and manual copy/export cannot be prevented cryptographically.
- **Key Loss:** If all authorized devices for a group lose local keys, historical ciphertext archives become permanently unreadable.
- **GPS Spoofing:** Location coordinates and selfies are *reviewable operational evidence*, never guaranteed anti-spoofing proof.
- **Meeting Media:** Phase 4 LiveKit calls are DTLS-SRTP transport-encrypted (server-mediated), NOT E2EE.
- **Single-Host Outage:** Home Server power, ISP, or disk failure disrupts availability unless off-site encrypted backups and monitoring are maintained.
