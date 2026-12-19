# iMAI — Phase 0 Feasibility, OpenMLS & Flutter–Rust Technical Report

**Date:** 2026-12-18  
**Phase:** Phase 0 — Architecture & Cryptography Proof of Concept  
**Status:** Static architectural verification complete; native compilation & hardware benchmarks **PENDING** on target host.

---

## 1. Honest Verification of Authoring Environment

Checked directly via shell probe:
- **Available:** `node v22.24.0`, `npm 10.9.9`, `bun 1.4.5`, `python3 3.11.2`
- **Missing:** `go`, `rustc`, `cargo`, `flutter`, `dart`, `docker`, `psql`, `redis-cli`

**Consequence:** No Rust/OpenMLS compilation, Flutter/Dart native build, Android/iOS device test, or PostgreSQL migration execution was run in this container. All unexecuted runtime checks are explicitly marked **PENDING** and reproducible scripts/commands are provided in `docs/operations/phase0_test_plan.md`.

---

## 2. Technology Stack Feasibility Assessment

| Layer | Candidate | Maturity & License | Feasibility Verdict | Key Risks / Notes |
|---|---|---|---|---|
| Mobile Client | Flutter / Dart (Android 10+, iOS 15+) | High / BSD-3-Clause | **FEASIBLE** | Camera, GPS, background sync, and memory management for 750 MB chunked streaming require native plugin verification. |
| Crypto Bridge | `flutter_rust_bridge` v2 (FRB v2) | High / MIT | **FEASIBLE (PoC required)** | Replaces manual `dart:ffi` structs; supports CargoKit/Native Assets. Must verify release-build symbol stripping on iOS & Android NDK ABI configs. |
| Group E2EE | `openmls` (`0.9.x`, verified latest `0.9.2`) | Medium-High / MIT | **CANDIDATE (Gate Required)** | Implements RFC 9420. Provides `StorageProvider` + `openmls_sqlite_storage` (`0.3.x`). **Does NOT include networking, concurrency, or push**; iMAI must supply a strict linearizing Delivery Service (CAS per epoch). |
| Local Encrypted DB | SQLCipher via `rusqlite` (`sqlcipher` feature) | High / BSD-3-Clause | **FEASIBLE (Gate Required)** | Single transactional DB owned by Rust prevents crash desync between MLS ratchet state and stored messages. Key stored in Android Keystore / iOS Keychain. |
| Backend API | Go 1.23+ Modular Monolith | Very High / BSD-3-Clause | **FEASIBLE** | Low RAM footprint ideal for Home Server / VPS; strong stdlib crypto & concurrency (`chi`/`net/http` + `pgx` + `redis`). |
| Database | PostgreSQL 16+ | Very High / PostgreSQL | **FEASIBLE** | Supports `UNIQUE NULLS NOT DISTINCT`, composite multi-tenant FKs, Row-Level Security (RLS), and partitioning. |
| Cache / Queue / Limits | Redis 7+ | Very High / RSALv2 or Valkey (BSD-3) | **FEASIBLE** | Atomic Lua script enforces 60s sender cooldown, single-use 30s WS tickets, pub/sub revocation. **License note:** Evaluate **Valkey** as drop-in BSD-3 alternative if strict OSS packaging matters. |
| Object Storage | MinIO (S3-compatible) | High / AGPL-3.0 | **FEASIBLE** | Compatible with AGPL-3.0; verify latest MinIO community distribution/maintenance or keep S3 abstraction clean so Garage/SeaweedFS/RustFS can swap in seamlessly. |
| Reverse Proxy | Caddy 2 | Very High / Apache-2.0 | **FEASIBLE** | Auto TLS, HTTP/3, simple config. Must tune `request_body`/timeouts for resumable chunked uploads and disable buffering for SSE/WSS. |
| Meetings SFU | LiveKit Server + Flutter SDK | High / Apache-2.0 | **FEASIBLE (DTLS-SRTP only)** | Label honestly as **transport-encrypted group calls**, NOT E2EE, until SFrame client-side E2EE is separately validated. |
| Backups | `restic` / `age` | Very High / BSD-2 / BSD-3 | **FEASIBLE** | Client-side encryption before leaving host; decryption key MUST live off-server. |
| Push | FCM / APNs | Standard / Proprietary | **FEASIBLE (Optional)** | Zero-metadata wakeup only; external servers observe wake timing/IP unless disabled for VPN-only orgs. |
| Alerts | Telegram Bot / WhatsApp Cloud API | Standard | **FEASIBLE (Online-only)** | Official WhatsApp Business API requires Meta verification, pre-approved templates, and outbound internet. |
| Licensing | GNU AGPL-3.0 | Legal gate | **CAUTION** | Server + backend compatible. **Apple App Store distribution of pure AGPL-3.0 mobile apps has well-known DRM/clause-13 friction** — obtain legal review (e.g., CLA + App Store linking exception or internal APK/Enterprise distribution). |

---

## 3. Flutter + Rust Crypto Bridge Validation Design

### Boundary Contract Rules
1. **No raw private keys cross FFI into Dart heap.** Keys are generated, stored, and used exclusively inside Rust + OS secure storage (Keystore/Keychain wraps the SQLCipher master key).
2. **Narrow, versioned API surface:** Opaque bytes (`Vec<u8>` / `Uint8List`) and typed structs for `CryptoError`, `GroupEpochState`, `EncryptedEnvelope`, `DecryptedPayload`, and `AttachmentChunkMeta`.
3. **Single-owner persistence:** Rust owns the single encrypted SQLCipher DB (`openmls_sqlite_storage` + `messages_local` + `epoch_key_vault` tables). Every `process_commit` or `decrypt_message` executes inside **one SQLite transaction** so process kill cannot leave MLS ratchet state ahead of/behind local messages.
4. **Thread safety:** All heavy crypto operations (KeyPackage generation, group commits, 8 MiB chunk AEAD) run on Rust async/worker threads — never blocking the Flutter UI isolate.

### Android & iOS Build Checks Required on Target Host
- Android: `ANDROID_NDK_HOME` configured; build `arm64-v8a` (primary) and `armeabi-v7a` (legacy); verify OpenSSL/SQLCipher bundling vs. RustCrypto pure-Rust backends (prefer `openmls_rust_crypto` pure-Rust backend to avoid fragile OpenSSL cross-compiles!).
- iOS: Targets `aarch64-apple-ios` and `aarch64-apple-ios-sim`; verify Xcode static lib linking and `dummy_method_to_enforce_bundling` so dead-code stripping does not remove FRB symbols.

---

## 4. OpenMLS Feasibility Evaluation for Group E2EE

### Strengths
- Standardized **RFC 9420** protocol (not custom cryptography).
- Native **MIT license**, compatible with AGPL-3.0.
- Supports **TreeKEM** logarithmic group key updates (`O(log N)` commit size vs. pairwise Signal `O(N)`).
- Supports modular **`CryptoProvider`** (`openmls_rust_crypto` avoids C OpenSSL cross-compile pain) and **`StorageProvider`** (`openmls_sqlite_storage`).
- Built-in **epoch-based forward secrecy (FS)** and **post-compromise security (PCS)**.

### Critical Challenges & Mitigations
| Challenge | Why It Matters for iMAI | Required Mitigation |
|---|---|---|
| **No built-in Delivery Service** | Two admins adding/removing members simultaneously causes epoch forks. | Go backend enforces strict CAS linearizing (`UNIQUE (group_id, epoch)` on commits) returning `409 EPOCH_CONFLICT`. |
| **Admin Removal vs. Zero-Knowledge Server** | Server cannot generate an MLS `Remove` Commit on suspension. | Server revokes tokens/WSS immediately, sets `removal_pending = true`, blocks new chat messages until an online authorized client commits the removal (`ADR-009`). |
| **Archive Re-Decryption vs. Forward Secrecy** | RFC 9420 deletes old epoch secrets; server archives become unreadable if client wipes local DB. | Client retains decrypted messages in SQLCipher; optional encrypted local backup/transfer. **Never** store group decryption keys on server (`ADR-004`). |
| **Multi-Device Leaf Management** | Each phone is a separate MLS leaf; user removal = remove ALL user device leaves. | Cap v1.0 at max 2 active devices/employee (`ADR-007`). Track `device_id` ↔ MLS leaf mapping explicitly. |
| **Large Groups & KeyPackage Exhaustion** | Adding a member consumes 1 KeyPackage per device; running out blocks adds. | Client refills pool automatically when server reports `< 5` unconsumed KeyPackages remaining. |
| **Binary Size & Performance** | `openmls` + `rusqlite`/`sqlcipher` adds ~8–15 MiB per ABI. | Measure stripped release `.apk`/`.ipa` size and commit latency for 5/25/100 devices in Phase 0. |

### Fallback Criteria (If OpenMLS Fails Phase 0)
If OpenMLS exhibits unresolved cross-platform SQLCipher build failures, unacceptable commit latency (> 2s for 50 devices), or unresolvable state-corruption bugs under crash testing:
1. **Option B:** Evaluate AWS **`mls-rs`** (`mls-rs-provider-sqlite` with `sqlcipher-bundled`).
2. **Option C:** Evaluate Matrix **`vodozemac`** (Olm/Megolm) — simpler epoch model and smaller mobile footprint, though lacks MLS TreeKEM PCS guarantees for large groups.
3. **Rule:** Never fall back to inventing custom group encryption.

### Cipher Suite Comparison (Benchmark Both in Phase 0)
- `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` — constant-time software performance on older ARM phones without hardware AES extensions.
- `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` — mandatory-to-implement RFC 9420 default; faster on modern ARMv8 devices with AES hardware instructions.

---

## 5. Summary of Phase 0 Technical Risks & Limitations

1. **Unverified Native Runtime:** Because this authoring container lacks Rust/Flutter/Go/Docker, all native Phase 0 tests remain **PENDING** until executed on a build host.
2. **Archive Loss on Total Device Loss:** In genuine E2EE without server escrow, losing all authorized devices permanently prevents decrypting archived ciphertext.
3. **Endpoint Compromise:** Rooted/jailbroken phones, malware, screenshots, and user copy/export remain outside E2EE protection.
4. **GPS Spoofing:** Mobile GPS coordinates and selfie images provide *reviewable evidence*, not cryptographic proof of physical presence.
5. **Home Server Physical Reliability:** Single-host UPS, ISP upload speed (critical for 750 MB attachments), NAT/CGNAT, and disk redundancy must be handled operationally.
6. **External Metadata:** Optional FCM/APNs, Google Sheets, Telegram, WhatsApp, and AI providers touch external networks; air-gapped/VPN-only deployments should disable them.
