# Phase 0 — Verification & Go/No-Go Test Plan

Do **NOT** advance to Phase 1 until every gate below is executed and recorded on target hardware.

## Prerequisites on Test Host
- Linux (Debian/Ubuntu) or macOS (required for iOS Xcode build)
- Rust stable + `rustup` mobile targets + `flutter_rust_bridge_codegen` (v2)
- Flutter SDK + Dart + Android NDK (and Xcode for iOS)
- Docker + Compose v2 + PostgreSQL 16+ + Redis 7+ + MinIO

## Step 1 — Validate Database Schema Baseline (PostgreSQL 16+)
```bash
docker run --rm --name imai-pg-test -e POSTGRES_PASSWORD=testpass -p 5432:5432 -d postgres:16-alpine
sleep 3
psql "postgres://postgres:testpass@127.0.0.1:5432/postgres" -v ON_ERROR_STOP=1 -f imai/services/api/migrations/0001_init_hardened.sql
```
**Pass criteria:**
- Schema applies cleanly with zero errors.
- Inserting two `user_roles` rows with identical `(org, user, role, 'organization', NULL)` fails (`uq_user_roles_assignment`).
- Inserting two `commit` rows into `crypto_group_state_events` for the same `(group_id, epoch)` fails (`uq_crypto_commit_per_epoch`).
- Deleting a row from `messages` does **not** delete linked `message_attachments`.
- Inserting mismatched `employee_id` or `shift_id` into `attendance_records` fails composite FK checks.
- RLS returns zero rows when `app.current_org_id` is unset or belongs to another org.

## Step 2 — Validate OpenAPI 3.1 Contract
```bash
npx @redocly/cli lint imai/services/api/api/openapi.yaml
```
**Pass criteria:** Zero syntax or schema errors; zero DM or 1:1 call routes exist.

## Step 3 — Rust Crypto Core Unit Tests (AEAD Streaming + Ceiling)
```bash
cd imai/packages/crypto-core-rust
cargo test
```
**Pass criteria:**
- `attachment_stream::tests::round_trip_and_tamper_resistance` passes.
- `attachment_stream::tests::enforces_750_mb_ceiling` passes.
- Extend `tests/mls_lifecycle_poc.rs` with full `openmls 0.9` group lifecycle assertions once Cargo resolves dependencies.

## Step 4 — Mandatory Cross-Platform OpenMLS + FRB v2 Hardware Matrix
| # | Test Case | Pass Criteria |
|---|---|---|
| 1 | Android `arm64-v8a` + iOS `arm64` build | Compiles & launches via `flutter_rust_bridge` v2; no stripped symbols in release mode |
| 2 | Cipher suite benchmark (5, 25, 100 leaves) | Record commit latency & payload size for both `CHACHA20POLY1305` and `AES128GCM` |
| 3 | Group create → Add B & C → Encrypt/Decrypt | All active members decrypt identical plaintext |
| 4 | Remove Member B → Epoch `N → N+1` | Member B **fails** decrypting epoch `N+1`; Member C **succeeds** |
| 5 | Concurrent Commit race | Exactly one Commit wins (`200`), loser receives `409 EPOCH_CONFLICT` and rebases cleanly |
| 6 | Offline catch-up across 3 epochs / 20 msgs | Reconnected device syncs without gap or panic |
| 7 | Crash mid-decrypt / mid-commit (SQLCipher) | Relaunch leaves MLS state consistent (no permanent desync) |
| 8 | 750 MB chunked streaming attach test | Peak mobile RSS **< 120 MiB**; tampered/truncated chunk fails authentication |
| 9 | Archive replay vs. fresh device | Existing device decrypts retained history; brand-new device **cannot** decrypt pre-join archive |

## Step 5 — Phase 0 Exit Decision Record
Record final verdict in `docs/architecture/phase0_signoff.md`:
- **GO:** Proceed to Phase 1 (Server Foundation) using approved cipher suite & FRB v2 versions.
- **HOLD / PIVOT:** Pause E2EE implementation and evaluate `mls-rs` or `vodozemac` instead of writing custom crypto.
