# RBAC Permission Matrix — iMAI (Phase 1 Default Least-Privilege)

All permissions are enforced **server-side** on every protected request via `RequirePermission` + PostgreSQL Row-Level Security (`app.current_org_id`). Permissions are assignable per role and scope (`organization`, `department`, `team`, `group`).

| Permission Key | Owner | Manager | Leader | Employee | MFA Required (Privileged) |
|---|:---:|:---:|:---:|:---:|:---:|
| `org.manage` | ✅ | ❌ | ❌ | ❌ | ✅ |
| `roles.manage` | ✅ | ❌ | ❌ | ❌ | ✅ |
| `backups.manage` | ✅ | ❌ | ❌ | ❌ | ✅ |
| `integrations.manage` | ✅ | ❌ | ❌ | ❌ | ✅ |
| `ai.manage` | ✅ | ❌ | ❌ | ❌ | ✅ |
| `archive.manage` | ✅ | ❌ | ❌ | ❌ | ✅ |
| `departments.manage` | ✅ | ✅ | ❌ | ❌ | ✅ (Owner/Mgr) |
| `teams.manage` | ✅ | ✅ | ❌ | ❌ | ✅ (Owner/Mgr) |
| `users.manage` | ✅ | ✅ | ❌ | ❌ | ✅ (Owner/Mgr) |
| `users.suspend` | ✅ | ✅ | ❌ | ❌ | ✅ |
| `devices.manage` | ✅ | ✅ | ❌ | ❌ | ✅ |
| `groups.manage` | ✅ | ✅ | ❌* | ❌ | ✅ (Owner/Mgr) |
| `forum.manage` | ✅ | ✅ | ❌* | ❌ | ✅ (Owner/Mgr) |
| `shifts.manage` | ✅ | ✅ | ❌* | ❌ | ✅ (Owner/Mgr) |
| `attendance.review` | ✅ | ✅ | ❌* | ❌ | ✅ (Owner/Mgr) |
| `attendance.export` | ✅ | ✅ | ❌ | ❌ | ✅ (Owner/Mgr) |
| `meetings.manage` | ✅ | ✅ | ❌* | ❌ | ✅ (Owner/Mgr) |
| `ai.use` | ✅ | ✅ | ❌* | ❌ | ✅ (Owner/Mgr) |
| `audit.read` | ✅ | ✅ | ❌ | ❌ | ✅ |
| `health.read` | ✅ | ✅ | ❌ | ❌ | ✅ (Owner/Mgr) |
| `archive.read` | ✅ | ✅ | ❌ | ❌ | ✅ (Owner/Mgr) |
| `messages.read` | ✅ | ✅ | ✅ | ✅ | (Phase 2) |
| `messages.send` | ✅ | ✅ | ✅ | ✅ | (Phase 2) |
| `crypto.manage` | ✅ | ✅ | ✅ | ✅ | (Phase 2) |
| `shifts.read` | ✅ | ✅ | ✅ | ✅ | (Phase 3) |
| `attendance.submit` | ✅ | ✅ | ✅ | ✅ | (Phase 3) |
| `meetings.join` | ✅ | ✅ | ✅ | ✅ | (Phase 4) |

\* `Leader` is **denied by default** for administrative/operational management permissions. Organizations may explicitly grant scoped permissions via custom roles (`POST /api/v1/roles`, `PUT /api/v1/users/{id}/roles`) rather than assuming all Leaders or Managers share identical privileges.
