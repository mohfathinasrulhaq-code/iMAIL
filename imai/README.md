# iMAI — Private Enterprise Communication Platform (Phase 0)

> **Your Company. Your Server. Your Privacy.**  
> **License:** GNU Affero General Public License v3.0 (AGPL-3.0)  
> **Status:** `PHASE 0 — ARCHITECTURE & CRYPTOGRAPHY PROOF OF CONCEPT` (NOT production-ready)

## Overview

`iMAI` is a self-hosted, mobile-first (Android & iOS) enterprise communication and workforce management platform with group/forum E2EE, encrypted attachments (up to 750 MB ceiling), 7-day active chat window + fail-closed ciphertext archive, shift scheduling, GPS/selfie attendance evidence, group WebRTC meetings, and privileged AI/alert integrations.

**Product Restrictions (Enforced Server-Side):**
- Group/forum messaging only — **no direct messages (DMs)** and **no 1:1 audio/video calls**.
- Public self-registration disabled; employee identities are administrator-managed.
- Default sender cooldown: **60 seconds** per sender (applies to chat messages only, not MLS control traffic).
- Maximum attachment ceiling: **750 MB** (chunked AEAD streaming, org-configurable lower default).

## Phase 0 Scope & Honest Status

This directory contains **Phase 0 deliverables only** — no Phase 1+ application services or mobile UI screens have been built yet.

| Deliverable | Path | Verification Status |
|---|---|---|
| Feasibility & Stack Report | `docs/architecture/phase0_feasibility_report.md` | Complete |
| ADRs (`ADR-001` – `ADR-014`) | `docs/decisions/ADR-001-to-014.md` | Complete (proposed) |
| Threat Model & Residual Risks | `docs/security/threat_model_phase0.md` | Complete |
| Database Schema Review | `docs/database/schema_review.md` | Complete |
| Hardened PostgreSQL Baseline | `services/api/migrations/0001_init_hardened.sql` | Static syntax checked (needs live Postgres 16+) |
| OpenAPI 3.1 Contract | `services/api/api/openapi.yaml` | Syntax checked (needs OpenAPI linter / codegen) |
| WebSocket Protocol Spec | `docs/api/websocket_protocol.md` | Complete |
| Rust OpenMLS PoC Crate | `packages/crypto-core-rust/` | **Uncompiled here** (`rustc`/`cargo` absent) |
| Crypto Bridge & Dart Contract | `services/crypto-bridge/README.md`, `apps/mobile/lib/core/security/crypto_bridge_contract.dart` | **Uncompiled here** (`flutter`/`dart` absent) |
| Phase 0 Test & Exit Gate Plan | `docs/operations/phase0_test_plan.md` | Ready to run on target host |

## Required Host Toolchains (Not Present in Authoring Container)

To compile and execute the Phase 0 PoC tests, use a Linux or macOS host with:
- Rust stable (`rustup`) + targets `aarch64-linux-android`, `armv7-linux-androideabi`, `aarch64-apple-ios`, `aarch64-apple-ios-sim`
- `flutter_rust_bridge_codegen` (v2)
- Flutter SDK + Dart + Android NDK (and Xcode on macOS for iOS)
- Go 1.23+ (for the Delivery Service stub in Phase 0 / API in Phase 1)
- Docker + Docker Compose v2 + PostgreSQL 16+ + Redis 7+ + MinIO

## Security Disclaimer

Do **not** claim iMAI E2EE or meetings are production-ready until Phase 0 gates pass on physical Android/iOS devices and independent cryptographic/security review is completed.
