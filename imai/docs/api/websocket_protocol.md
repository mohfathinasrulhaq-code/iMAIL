# WebSocket Protocol Contract — iMAI (`/api/v1/ws`)

## Connection & Security
1. Client requests a short-lived ticket via `POST /api/v1/auth/ws-ticket` (valid `30s`, single-use, stored in Redis).
2. Client connects over `wss://<host>/api/v1/ws?ticket=<opaque_ticket>`.
3. Server atomically consumes the ticket (`GETDEL`), binds connection to `(org_id, user_id, device_id, session_id)`, and subscribes to authorized group rooms + user revocation channel.
4. **Never pass JWT access tokens in query strings.**
5. Heartbeat: server sends `ping` every `25s`; disconnects idle connections after `60s`.
6. Instant revocation: on session/device revoke or employee suspension, Redis pub/sub delivers `session.revoked` and server closes socket with code `4401`.

## Envelope Format
All frames carry **opaque IDs and minimal routing metadata only — never plaintext message bodies**.

```json
{
  "type": "message.created",
  "event_id": "01J...",
  "occurred_at": "2026-12-18T12:00:00Z",
  "data": {
    "group_id": "uuid",
    "message_id": "uuid",
    "server_seq": 142,
    "crypto_epoch": 7,
    "sender_user_id": "uuid"
  }
}
```

## Event Catalog
| Event Type | `data` Fields | Purpose |
|---|---|---|
| `message.created` | `group_id`, `message_id`, `server_seq`, `crypto_epoch`, `sender_user_id` | Triggers client delta fetch & local Rust decrypt |
| `message.receipt` | `group_id`, `message_id`, `user_id`, `receipt_type` | Delivery/read indicator metadata |
| `group.updated` | `group_id`, `current_epoch`, `removal_pending`, `change_type` | Signals membership change or epoch gate |
| `crypto.event` | `group_id`, `epoch`, `event_type`, `event_id` | Signals Welcome/Commit/Proposal ready to fetch |
| `attendance.updated` | `record_id`, `review_status` | Live status refresh for employee/manager |
| `meeting.updated` | `meeting_id`, `status` | Room scheduled/live/ended |
| `system.alert` | `event_id`, `severity`, `component`, `event_code` | Operational health alert (privileged roles only) |
| `session.revoked` | `reason` | Sent immediately prior to WS close `4401` |
