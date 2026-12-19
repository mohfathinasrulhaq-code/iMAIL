# iMAI — Software Requirements Specification & Technical Design
**Version:** 1.0  
**Status:** Initial baseline for engineering review  
**Product:** iMAI — Private Enterprise Communication Platform  
**License target:** GNU Affero General Public License v3.0 (AGPL-3.0)

## 1. Executive summary

iMAI is a mobile-first, open-source, self-hosted communication and workforce operations platform for organizations. Each organization operates an iMAI server on a Home Server or VPS. Employees use the Android/iOS application and authenticate with accounts provisioned by authorized organization administrators.

The platform provides group/forum communication, employee and role administration, shift scheduling, attendance evidence, group meetings, AI integrations for privileged roles, operational monitoring, and encrypted message archiving.

### 1.1 Confirmed product decisions

| Area | Decision |
|---|---|
| Client platform | Mobile: Android and iOS |
| Connectivity | Hybrid: local network and secure remote internet access |
| Messaging security | End-to-end encryption (E2EE) |
| Chat storage | Archive |
| License | AGPL-3.0 |
| Product name | iMAI |

### 1.2 Product principles

1. Self-hosted by default; the organization controls its server and data.
2. Mobile-only client scope for v1.0; no public web chat client in the initial release.
3. No employee-to-employee direct messages and no personal calls.
4. Group/forum communication only.
5. Server-side authorization is mandatory; hiding UI controls is not authorization.
6. E2EE means the server stores and routes ciphertext, not message plaintext.
7. Administrative authority does not automatically grant access to decrypted messages.
8. Security claims must be supported by implementation, tests, and independent review.

## 2. Scope

### 2.1 In scope

- Android and iOS application.
- Organization server registration/pairing and secure connection.
- Employee accounts created/invited by Owner/Manager/authorized Leader.
- Role-based access control (RBAC).
- Group chat, forum, announcements, and attachments.
- Group E2EE and encrypted attachment transfer.
- Seven-day active chat window followed by encrypted archive workflow.
- Shift scheduling and attendance with code, GPS, and selfie evidence.
- Manager/Owner/Leader group meeting rooms.
- Privileged AI provider integrations.
- Google Sheets attendance export.
- Telegram and official WhatsApp API operational alerts.
- Server health, audit, backup, restore, and retention controls.

### 2.2 Out of scope for v1.0

- Personal direct messages.
- Personal one-to-one audio/video calls.
- Public self-registration.
- User-controlled profile identity fields.
- Browser-based chat client.
- Server-side plaintext search or content moderation of E2EE messages.
- Automatic AI reading of private group conversations.
- Guaranteed GPS anti-spoofing or guaranteed identity proof from a selfie.
- Multi-organization SaaS hosted by the iMAI project maintainers.

## 3. Stakeholders and roles

| Role | Main responsibilities |
|---|---|
| Owner | Organization owner; manages server-level organization settings, administrators, policies, integrations, backups, and security settings. |
| Manager | Manages employees, groups, shifts, attendance, meetings, AI integrations, and reports within granted scope. |
| Leader | Manages assigned teams/groups and operational coordination within granted scope. |
| Employee | Uses assigned groups, reads announcements, sends group messages, views shifts, and submits attendance. |

Permission must be scoped by organization, department, team, and resource. A role name alone must not bypass resource-level checks.

## 4. Functional requirements

### 4.1 Server onboarding and connectivity

- **FR-SRV-001:** The mobile app shall allow an employee to add an organization server using a QR pairing code or manually entered server URL.
- **FR-SRV-002:** Pairing shall verify server identity using a signed, short-lived enrollment token and a server public-key fingerprint.
- **FR-SRV-003:** The app shall support LAN URLs and secure remote URLs.
- **FR-SRV-004:** The app shall reject invalid TLS certificates and warn on server identity changes.
- **FR-SRV-005:** Remote access guidance shall support VPN-first deployment (e.g. WireGuard) or HTTPS reverse proxy.
- **FR-SRV-006:** An IP address alone shall never be treated as proof of server identity or user authorization.

### 4.2 Authentication and account lifecycle

- **FR-AUTH-001:** Public self-registration shall be disabled.
- **FR-AUTH-002:** Authorized administrators shall create or invite employee accounts.
- **FR-AUTH-003:** The system shall support secure password authentication and recommend MFA for privileged roles.
- **FR-AUTH-004:** The system shall support session listing and revocation.
- **FR-AUTH-005:** Administrators shall be able to suspend, reactivate, and deactivate accounts.
- **FR-AUTH-006:** Employee identity fields (official display name, employee ID, job title, profile image) shall be administrator-managed.
- **FR-AUTH-007:** Passwords shall be stored using a modern password hashing algorithm such as Argon2id, never reversible encryption.

### 4.3 Organization, employee, and RBAC management

- **FR-ORG-001:** The system shall store organization profile and policy settings.
- **FR-ORG-002:** The system shall store employee ID, name, department, position, employment status, and manager relationship.
- **FR-ORG-003:** Owner/authorized administrators shall assign roles and resource scopes.
- **FR-ORG-004:** Every protected API request shall perform server-side authorization.
- **FR-ORG-005:** Sensitive administrative actions shall create audit events.
- **FR-ORG-006:** The system shall support group membership changes and record the actor and timestamp.

### 4.4 Group and forum messaging

- **FR-MSG-001:** Users shall only send and receive messages in groups/forums for which they have active membership.
- **FR-MSG-002:** Personal direct messaging shall not be implemented.
- **FR-MSG-003:** Messages shall be encrypted on the sender device before upload.
- **FR-MSG-004:** The server shall store and relay ciphertext and necessary routing metadata only.
- **FR-MSG-005:** Group membership changes shall trigger the E2EE group protocol's required key-state transition.
- **FR-MSG-006:** The initial anti-spam cooldown shall be 60 seconds per sender, configurable by authorized policy.
- **FR-MSG-007:** The server shall enforce rate limits; client-side timers are not sufficient.
- **FR-MSG-008:** The system shall support delivery state metadata without exposing message plaintext.
- **FR-MSG-009:** The system shall support encrypted attachments up to a configurable limit, with an absolute product ceiling of 750 MB.
- **FR-MSG-010:** The client shall encrypt attachment content before upload; the server shall store ciphertext objects.
- **FR-MSG-011:** The server shall validate upload size, quota, content length, authentication, and access scope.
- **FR-MSG-012:** The system shall not offer server-side plaintext search in E2EE conversations.

### 4.5 Chat archive and retention

- **FR-ARC-001:** The system shall keep recent messages in the active messaging store for a configurable period; default is seven days.
- **FR-ARC-002:** After the active period, messages shall be moved to archive storage without decrypting them on the server.
- **FR-ARC-003:** The archive job shall verify object count, checksums, and database references before deleting active copies.
- **FR-ARC-004:** The archive shall retain ciphertext and required protocol metadata; keys remain under client/device control.
- **FR-ARC-005:** Authorized clients shall be able to retrieve archive ciphertext and decrypt it if they possess valid group key history.
- **FR-ARC-006:** Failed or unverifiable archive jobs shall not delete active data.
- **FR-ARC-007:** Backup and archive are separate concepts: archive is application retention; backup is disaster recovery.
- **FR-ARC-008:** The organization shall configure archive retention and deletion policy.

### 4.6 Shift and attendance

- **FR-ATT-001:** Authorized roles shall create shifts and assign employees.
- **FR-ATT-002:** Authorized roles shall create random attendance codes scoped to a shift and, where applicable, a location.
- **FR-ATT-003:** Attendance codes shall expire within 24 hours at most; recommended default is the shift window.
- **FR-ATT-004:** A code shall be single-use per employee and shall not be reused across shifts.
- **FR-ATT-005:** Attendance submission shall include server timestamp, selected assigned shift, code, GPS coordinates, accuracy, and selfie evidence where policy requires.
- **FR-ATT-006:** The server shall validate employee status, shift assignment, code validity, geofence, duplicate submission, and time window.
- **FR-ATT-007:** The system shall flag suspicious or low-confidence GPS evidence for review rather than claiming GPS is spoof-proof.
- **FR-ATT-008:** Authorized managers shall review, approve, reject, or correct attendance with an audit reason.
- **FR-ATT-009:** Attendance evidence shall have a configurable retention policy and restricted access.
- **FR-ATT-010:** The system shall export approved attendance records to Google Sheets through a server-side integration.

### 4.7 Meetings

- **FR-MTG-001:** Authorized roles shall create scheduled group meeting rooms.
- **FR-MTG-002:** Employees shall join only meetings for which they are authorized.
- **FR-MTG-003:** The system shall not provide personal one-to-one calling.
- **FR-MTG-004:** Meeting media shall use WebRTC and a dedicated SFU service.
- **FR-MTG-005:** Meeting encryption properties and limitations shall be documented separately from chat E2EE.
- **FR-MTG-006:** Meeting creation, moderation, and participant events shall be auditable without recording meeting content by default.

### 4.8 AI and external integrations

- **FR-INT-001:** Owner/Manager/authorized Leader shall configure approved AI providers.
- **FR-INT-002:** Provider credentials shall be stored server-side and never shipped in the mobile app.
- **FR-INT-003:** AI agents shall use explicit tool allowlists, role permissions, budget limits, and audit logs.
- **FR-INT-004:** AI shall not automatically access E2EE chat plaintext.
- **FR-INT-005:** Any user-authorized message handoff to AI shall be explicit, visible, scoped, and documented.
- **FR-INT-006:** Google Sheets export shall use least-privilege OAuth/service-account permissions.
- **FR-INT-007:** Telegram and WhatsApp notifications shall contain operational metadata only by default; no secrets or confidential chat content.
- **FR-INT-008:** Integrations shall have health status, retry handling, and revocable credentials.

### 4.9 Administration, monitoring, and backup

- **FR-ADM-001:** The administration dashboard shall be mobile-optimized and restricted to authorized roles.
- **FR-ADM-002:** The system shall monitor API, database, storage, queue, WebSocket, and backup health.
- **FR-ADM-003:** Security-relevant events shall be written to append-oriented audit logs.
- **FR-ADM-004:** The system shall support scheduled encrypted backups.
- **FR-ADM-005:** Backup jobs shall report success/failure and alert administrators.
- **FR-ADM-006:** Restore procedures shall be documented and tested.
- **FR-ADM-007:** Backups shall be stored separately from the primary server where feasible.
- **FR-ADM-008:** System logs shall not contain passwords, tokens, API keys, or message plaintext.

## 5. Non-functional requirements

- **NFR-SEC-001:** All network traffic shall use TLS; realtime connections shall use WSS.
- **NFR-SEC-002:** E2EE shall use an established, reviewed group protocol and audited cryptographic implementation; no custom cryptography.
- **NFR-SEC-003:** Device private keys shall be protected using platform secure storage (Android Keystore/iOS Keychain) where supported.
- **NFR-SEC-004:** The server shall not possess group decryption keys in the normal E2EE mode.
- **NFR-SEC-005:** Privileged roles shall support MFA.
- **NFR-SEC-006:** API authorization shall be tested for horizontal and vertical privilege escalation.
- **NFR-PRV-001:** GPS, selfie, and employee data collection shall be purpose-limited, disclosed, access-controlled, and retained only as long as required.
- **NFR-REL-001:** Failed archive or backup verification shall fail closed and preserve source data.
- **NFR-REL-002:** Database migrations shall be versioned and reversible where practical.
- **NFR-PERF-001:** Initial target: support 500 registered employees and 100 concurrent active mobile sessions on a modest server; validate through load testing before claiming capacity.
- **NFR-PERF-002:** Message delivery target: p95 under 2 seconds on a healthy LAN/network, excluding push-notification delays.
- **NFR-MNT-001:** Backend shall use modular boundaries, automated tests, structured logs, and documented APIs.
- **NFR-PORT-001:** Server shall be deployable on supported Linux distributions using Docker Compose.
- **NFR-ACC-001:** Mobile UI shall support accessible labels, scalable text, and clear offline/error states.
- **NFR-OSS-001:** Source distribution shall include AGPL-3.0 license text, notices, dependency attribution, and corresponding-source compliance process.

## 6. Final target architecture

### 6.1 Technology baseline

| Layer | Baseline |
|---|---|
| Mobile | Flutter / Dart, Android and iOS |
| Local database | SQLite with SQLCipher or equivalent encrypted local storage |
| Secure key storage | Android Keystore / iOS Keychain |
| Crypto engine | Rust crypto module; evaluate OpenMLS for MLS group E2EE; bind to Flutter via a reviewed FFI bridge |
| Backend | Go modular monolith, REST API |
| Realtime | WebSocket gateway, authenticated short-lived connection tickets |
| Database | PostgreSQL |
| Queue/cache/rate limit | Redis |
| Object storage | S3-compatible storage; MinIO for self-hosted deployments |
| Reverse proxy | Caddy or Nginx |
| Meetings | LiveKit SFU or equivalent WebRTC SFU |
| Deployment | Docker Compose on Debian/Ubuntu Server |
| Monitoring | Prometheus + Grafana optional; structured logs and health endpoints |
| Push | FCM for Android and APNs for iOS; payloads contain no sensitive message content |

**Crypto feasibility gate:** OpenMLS is a candidate, not an automatic production approval. Before building the full messaging feature, create a cross-platform proof of concept covering account creation, device enrollment, group creation, add/remove member, epoch transition, offline delivery, archive replay, and key recovery. If a maintained, audited Flutter-compatible MLS integration cannot be established, pause E2EE implementation and revisit the library/stack rather than writing a protocol from scratch.

### 6.2 Logical topology

```text
                   ┌───────────────────────────┐
                   │ Android / iOS (Flutter)   │
                   │ UI + local encrypted DB   │
                   │ Rust E2EE client module   │
                   └─────────────┬─────────────┘
                                 │ HTTPS / WSS
                     LAN or VPN / secure Internet
                                 │
                   ┌─────────────▼─────────────┐
                   │ Reverse Proxy (Caddy)     │
                   │ TLS, routing, limits      │
                   └─────────────┬─────────────┘
                                 │
             ┌───────────────────▼───────────────────┐
             │ iMAI Backend (Go modular monolith)    │
             │ Auth / RBAC / Org / Groups / Messages │
             │ Attendance / Archive / Integrations  │
             │ Audit / Admin / Device management    │
             └───────┬──────────┬──────────┬─────────┘
                     │          │          │
              ┌──────▼───┐ ┌────▼────┐ ┌───▼──────────┐
              │PostgreSQL│ │ Redis   │ │ S3/MinIO     │
              │metadata  │ │queue &  │ │ciphertext    │
              │ciphertext│ │limits   │ │attachments   │
              └──────────┘ └─────────┘ └──────────────┘

             Separate services:
             - LiveKit SFU for group meetings
             - FCM / APNs push notifications
             - Google Sheets / AI providers / Telegram / WhatsApp
```

### 6.3 Hybrid connection model

- **LAN mode:** mobile device connects to a local DNS name or private server address while on the company Wi-Fi.
- **Remote mode (recommended):** employee connects through WireGuard or another organization-managed VPN.
- **Remote mode (alternative):** public HTTPS domain behind Caddy/Nginx with strict TLS, firewall, rate limits, and hardened authentication.
- **Pairing:** administrator creates a short-lived QR enrollment token. QR includes server URL, server fingerprint, organization identifier, and one-time enrollment token. Do not put permanent credentials in QR.
- **Server identity:** pin/verify the server public-key fingerprint; warn and require explicit re-verification if it changes.
- **No automatic port forwarding:** Home Server setup should not require exposing database, Redis, or object-storage ports to the public internet.

### 6.4 E2EE message lifecycle

1. Sender's mobile client encrypts message content using the group protocol.
2. Client sends ciphertext envelope and minimal routing metadata over TLS.
3. Backend authorizes membership and rate limit, then stores/relays ciphertext.
4. Recipient fetches ciphertext and decrypts locally using its valid group state.
5. Attachments are encrypted on device; server stores only encrypted objects and opaque metadata.
6. Membership changes cause required MLS group state updates; removed members must not receive future epoch secrets.
7. Server archive stores ciphertext and protocol metadata. Decryption depends on authorized clients retaining valid key history.

**Important:** E2EE does not automatically protect compromised endpoints, screenshots, copied content, or a user who exports plaintext. It also conflicts with server-side content search, moderation, and automatic AI analysis. These are explicit product trade-offs.

### 6.5 Meeting security

Chat E2EE and meeting media encryption are separate security domains. A WebRTC SFU can relay media, but the team must explicitly decide whether media is transport-encrypted only or additionally end-to-end encrypted (for example, using SFrame/insertable streams where supported). Do not advertise meeting E2EE until client support, key distribution, recording behavior, and SFU limitations are tested.

## 7. Database schema overview

PostgreSQL is the selected relational database. Use UUID primary keys, UTC timestamps (`timestamptz`), foreign keys, unique constraints, and indexes. Store all message bodies as ciphertext `bytea` or opaque object references; never store plaintext message bodies.

### 7.1 Main entities

- Organization: `organizations`, `organization_settings`
- Identity: `users`, `employees`, `departments`, `positions`, `roles`, `permissions`, `user_roles`
- Device/auth: `devices`, `sessions`, `push_tokens`, `enrollment_tokens`
- Groups: `chat_groups`, `group_members`
- E2EE: `crypto_key_packages`, `crypto_group_state_events`
- Messaging: `messages`, `message_attachments`, `message_receipts`
- Archive: `archive_batches`, `archived_messages`
- Workforce: `work_shifts`, `shift_assignments`, `attendance_codes`, `attendance_records`, `attendance_evidence`
- Meetings: `meetings`, `meeting_participants`
- Integrations: `integrations`, `integration_events`
- Operations: `backup_jobs`, `audit_logs`, `system_events`

### 7.2 Data classification

- **Public organization metadata:** organization name and public server descriptor.
- **Internal personal data:** employee identifiers, department, role, schedule.
- **Sensitive attendance data:** GPS coordinates, accuracy, selfie evidence.
- **Security secrets:** password hashes, tokens, provider credentials, device private keys (private keys must remain client-side).
- **E2EE content:** ciphertext only on server; no plaintext message content.
- **Operational metadata:** sender, group, timestamp, ciphertext size, delivery state; minimize and define retention.

The accompanying `.sql` file contains an initial PostgreSQL DDL baseline. It is a starting migration, not a complete production schema; constraints, partitioning, row-level policies, and operational indexes must be reviewed before release.

## 8. API surface (initial inventory)

All routes are under `/api/v1`. Use access tokens with short lifetimes, refresh-token rotation, device binding, and server-side RBAC.

| Domain | Endpoint examples |
|---|---|
| Enrollment | `POST /servers/pair`, `POST /enrollments/accept` |
| Authentication | `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `POST /auth/mfa/verify` |
| Profile | `GET /me`, `GET /me/devices`, `DELETE /me/devices/{id}` |
| Organization | `GET /organization`, `PATCH /organization` |
| Employees | `GET/POST /employees`, `GET/PATCH /employees/{id}`, `POST /employees/{id}/suspend` |
| Roles | `GET/POST /roles`, `PUT /users/{id}/roles` |
| Groups | `GET/POST /groups`, `POST /groups/{id}/members`, `DELETE /groups/{id}/members/{userId}` |
| Messaging | `GET/POST /groups/{id}/messages`, `GET /messages/{id}`, `POST /messages/{id}/receipts` |
| Crypto | `POST /crypto/key-packages`, `GET /crypto/key-packages`, `POST /groups/{id}/crypto/events` |
| Attachments | `POST /uploads/init`, `PUT /uploads/{id}/parts/{part}`, `POST /uploads/{id}/complete`, `GET /attachments/{id}` |
| Archive | `POST /admin/archive/run`, `GET /groups/{id}/archive`, `GET /archive/jobs/{id}` |
| Shifts | `GET/POST /shifts`, `POST /shifts/{id}/assignments` |
| Attendance | `POST /attendance/codes`, `POST /attendance/check-in`, `GET /attendance/records`, `POST /attendance/{id}/review` |
| Meetings | `GET/POST /meetings`, `POST /meetings/{id}/join-token`, `POST /meetings/{id}/end` |
| Integrations | `GET/POST /integrations`, `POST /integrations/{id}/test`, `DELETE /integrations/{id}` |
| Admin/ops | `GET /admin/health`, `GET /admin/audit-logs`, `GET /admin/backups`, `POST /admin/backups/run` |

WebSocket events should include `message.created`, `message.receipt`, `group.updated`, `crypto.event`, `attendance.updated`, `meeting.updated`, and `system.alert`. Events must carry opaque IDs and minimal metadata, not plaintext chat.

## 9. Project repository structure

```text
imai/
├── apps/
│   └── mobile/
│       ├── android/
│       ├── ios/
│       ├── assets/
│       ├── lib/
│       │   ├── app/
│       │   ├── core/
│       │   │   ├── config/
│       │   │   ├── networking/
│       │   │   ├── security/
│       │   │   ├── storage/
│       │   │   └── routing/
│       │   ├── features/
│       │   │   ├── onboarding/
│       │   │   ├── authentication/
│       │   │   ├── dashboard/
│       │   │   ├── communication/
│       │   │   ├── employees/
│       │   │   ├── attendance/
│       │   │   ├── shifts/
│       │   │   ├── meetings/
│       │   │   ├── assistant/
│       │   │   └── settings/
│       │   └── main.dart
│       └── test/
├── services/
│   ├── api/
│   │   ├── cmd/server/
│   │   ├── internal/
│   │   │   ├── auth/
│   │   │   ├── organization/
│   │   │   ├── employees/
│   │   │   ├── rbac/
│   │   │   ├── groups/
│   │   │   ├── messaging/
│   │   │   ├── archive/
│   │   │   ├── attendance/
│   │   │   ├── shifts/
│   │   │   ├── meetings/
│   │   │   ├── integrations/
│   │   │   ├── audit/
│   │   │   └── health/
│   │   ├── migrations/
│   │   ├── api/
│   │   │   └── openapi.yaml
│   │   └── tests/
│   ├── realtime/
│   └── crypto-bridge/
├── packages/
│   ├── crypto-core-rust/
│   ├── api-contracts/
│   └── shared-models/
├── deploy/
│   ├── docker/
│   ├── compose/
│   ├── caddy/
│   ├── nginx/
│   ├── scripts/
│   └── monitoring/
├── docs/
│   ├── SRS.md
│   ├── architecture/
│   ├── security/
│   ├── database/
│   ├── api/
│   ├── operations/
│   └── decisions/
├── tools/
├── .env.example
├── LICENSE
├── README.md
├── CONTRIBUTING.md
└── SECURITY.md
```

### 9.1 Repository conventions

- `apps/mobile` contains Flutter UI and platform integrations only.
- `services/api` is a modular monolith initially; split services only when scale or isolation justifies it.
- `packages/crypto-core-rust` owns protocol operations and exposes a narrow FFI interface.
- `services/realtime` can begin inside the API process, but isolate its interface so it can be separated later.
- `deploy` contains reproducible deployment assets; never commit real secrets.
- `docs/decisions` contains Architecture Decision Records (ADRs).

## 10. Security threat model

| Threat | Primary mitigation |
|---|---|
| Stolen employee password | MFA, Argon2id, login throttling, session/device revocation |
| Malicious employee | RBAC, group membership checks, audit metadata, rate limiting |
| Compromised Home Server | OS hardening, firewall, patching, encrypted backups, least privilege, incident response |
| Network interception | TLS 1.3, certificate validation, server fingerprint verification |
| Server/database operator reading chats | Client-side E2EE; no server decryption keys |
| Removed group member reading future messages | MLS epoch transition and key rotation |
| Malicious attachment | Client encryption, size/type limits, safe preview, optional scanning in a controlled decrypting client |
| Fake attendance | Short-lived single-use code, geofence, accuracy threshold, anomaly review; GPS is not spoof-proof |
| Backup theft | Encryption, separate credentials, off-device copy, restore tests |
| AI credential leakage | Server-side secret storage, restricted permissions, rotation, audit |
| Push notification leakage | Generic notification text; fetch ciphertext after authenticated app wake |

### 10.1 Explicit residual risks

- A compromised employee phone can expose plaintext after decryption.
- Users can photograph or copy content displayed on screen.
- GPS can be spoofed on some devices.
- E2EE key loss may make archived messages permanently unreadable.
- Admin access to attendance evidence can expose sensitive employee data.
- Home Server power, disk, ISP, and physical-access failures can interrupt service.
- E2EE group membership changes and multi-device support are technically complex and require a dedicated proof of concept.

## 11. Delivery roadmap and acceptance gates

### Phase 0 — Architecture and security spike
Deliver SRS, threat model, ADRs, ERD, OpenAPI draft, Flutter/Rust crypto proof of concept.
**Exit gate:** demonstrated group create/add/remove/member epoch change/offline sync/archive decrypt; architecture and risks approved.

### Phase 1 — Server foundation
Docker Compose, server identity, pairing, authentication, MFA, employee records, RBAC, audit.
**Exit gate:** role tests pass; revoked user/device cannot access protected APIs.

### Phase 2 — Messaging
Groups, realtime, ciphertext envelopes, encrypted attachments, rate limiting, archive.
**Exit gate:** no plaintext in database/logs; membership change tests pass; archive restore/decrypt test passes.

### Phase 3 — Workforce
Departments, positions, shifts, attendance code, GPS/selfie workflow, review, Sheets export.
**Exit gate:** duplicate, expired, wrong-shift, out-of-geofence, and correction scenarios tested.

### Phase 4 — Meetings and integrations
Group meeting rooms, AI provider gateway, Telegram/WhatsApp alerts, monitoring.
**Exit gate:** role permissions, secret handling, cost limits, and meeting security properties verified.

### Phase 5 — Release hardening
Penetration test, dependency review, backup/restore drill, documentation, AGPL compliance, release pipeline.
**Exit gate:** security review completed; no unresolved critical/high vulnerabilities; install/upgrade/restore guides verified.

## 12. Open decisions before implementation

1. Minimum supported Android and iOS versions.
2. Whether iMAI v1 supports multiple devices per employee or one primary device.
3. Password-only login plus MFA, or passkeys as an additional option.
4. Whether archived ciphertext is retained for 30/90/365 days or organization-defined.
5. Whether attendance selfie is mandatory for every shift and exact evidence retention.
6. Whether meetings require true media E2EE or transport encryption only for first release.
7. Maximum concurrent users, expected message volume, and meeting room size.
8. Whether Google Sheets integration is OAuth per organization or service-account based.
9. Whether remote access is VPN-only by default or public HTTPS is also a first-class path.

## 13. Definition of done

A feature is done only when its acceptance criteria, automated tests, authorization checks, error states, documentation, migration, and operational behavior are verified. Security-sensitive features require threat-model updates and review. No mock integration or unimplemented security claim may be presented as production-ready.
