# Security Policy — iMAI

## Current Status

iMAI is currently in **Phase 0 (Architecture & Cryptography Proof of Concept)**.
- **E2EE Status:** Under evaluation (`OpenMLS` RFC 9420). **Not production-ready.**
- **Meetings Status:** Target architecture uses LiveKit SFU with **DTLS-SRTP transport encryption** (server-mediated). **Not end-to-end encrypted.**
- **GPS Attendance:** Flagged for anomaly review; **not spoof-proof**.

## Security Principles

1. Never commit secrets, API keys, `.env` files, TLS private keys, or backup encryption keys.
2. Never invent custom cryptographic algorithms; use established, reviewed primitives only.
3. Server stores and relays message ciphertext and minimal routing metadata only — zero plaintext chat in PostgreSQL, Redis, WebSocket events, logs, or push payloads.
4. Device private keys remain client-side inside OS secure storage (Android Keystore / iOS Keychain) and Rust memory boundaries.
5. Server identity is pinned via a long-lived Ed25519 public-key fingerprint (not leaf TLS cert pinning).
6. Privileged roles (`Owner`, `Manager`) require MFA before accessing administrative APIs.

## Explicit E2EE Trade-Offs & Residual Risks

- Server-side plaintext search, DLP, and automatic AI analysis of E2EE messages are unavailable.
- Removed members cannot decrypt future MLS epochs once a `Remove` Commit lands (server enforces `removal_pending` epoch gating).
- Lost device keys can make historical encrypted archives permanently unreadable.
- Compromised endpoints, screenshots, or user copy/export actions expose decrypted plaintext.

## Reporting a Vulnerability

Do not open public issues containing exploit details or credentials. Report security vulnerabilities privately to the organization's designated security contact with reproduction steps, affected component/version, and impact assessment.
