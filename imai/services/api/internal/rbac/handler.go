package rbac

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/imai-project/imai/services/api/internal/audit"
	"github.com/imai-project/imai/services/api/internal/auth"
	"github.com/imai-project/imai/services/api/internal/cache"
	"github.com/imai-project/imai/services/api/internal/database"
	"github.com/imai-project/imai/services/api/internal/httpx"
)

type Handler struct {
	DB    *database.DB
	Redis *cache.Redis
	Audit *audit.Service
}

func (h *Handler) ListRoles(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	type roleDTO struct {
		ID          uuid.UUID `json:"id"`
		RoleKey     string    `json:"role_key"`
		DisplayName string    `json:"display_name"`
		IsSystem    bool      `json:"is_system"`
		Permissions []string  `json:"permissions"`
	}
	var out []roleDTO
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `
			SELECT r.id, r.role_key, r.display_name, r.is_system,
			       COALESCE(array_agg(perm.permission_key) FILTER (WHERE perm.permission_key IS NOT NULL), '{}')
			FROM roles r
			LEFT JOIN role_permissions rp ON rp.role_id = r.id
			LEFT JOIN permissions perm ON perm.id = rp.permission_id
			WHERE r.organization_id = $1
			GROUP BY r.id
			ORDER BY r.is_system DESC, r.role_key ASC
		`, p.OrgID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var dto roleDTO
			if err := rows.Scan(&dto.ID, &dto.RoleKey, &dto.DisplayName, &dto.IsSystem, &dto.Permissions); err != nil {
				return err
			}
			out = append(out, dto)
		}
		return rows.Err()
	})
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load roles.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"roles": out})
}

func (h *Handler) CreateRole(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	var req struct {
		RoleKey     string   `json:"role_key"`
		DisplayName string   `json:"display_name"`
		Permissions []string `json:"permissions"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil || strings.TrimSpace(req.RoleKey) == "" || strings.TrimSpace(req.DisplayName) == "" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "role_key and display_name required.")
		return
	}

	// Caller cannot grant permissions they do not themselves hold globally
	for _, perm := range req.Permissions {
		if !p.HasPermission(perm) {
			httpx.Error(w, r, http.StatusForbidden, "PERMISSION_ESCALATION_DENIED", "Cannot attach permission you do not hold globally: "+perm)
			return
		}
	}

	var roleID uuid.UUID
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `
			INSERT INTO roles (organization_id, role_key, display_name, is_system)
			VALUES ($1,$2,$3,false) RETURNING id
		`, p.OrgID, strings.ToLower(strings.TrimSpace(req.RoleKey)), strings.TrimSpace(req.DisplayName)).Scan(&roleID); err != nil {
			return err
		}
		if len(req.Permissions) > 0 {
			tag, err := tx.Exec(r.Context(), `
				INSERT INTO role_permissions (role_id, permission_id)
				SELECT $1, id FROM permissions WHERE permission_key = ANY($2)
				ON CONFLICT DO NOTHING
			`, roleID, req.Permissions)
			if err != nil {
				return err
			}
			if int(tag.RowsAffected()) == 0 {
				return errors.New("no valid permissions matched")
			}
		}
		return nil
	})
	if err != nil {
		httpx.Error(w, r, http.StatusConflict, "ROLE_CREATE_FAILED", "Could not create role (duplicate key or invalid permission).")
		return
	}
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "rbac.role_created",
		ResourceType: "role", ResourceID: &roleID, Outcome: "success", SourceIP: httpx.ClientIP(r),
		Metadata: map[string]any{"role_key": req.RoleKey, "permissions": req.Permissions},
	})
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": roleID, "role_key": req.RoleKey})
}

// AssignUserRoles enforces:
//   - scope_id belongs to caller's organization for department/team/group scopes
//   - organization always keeps at least one active owner
//   - target user's active sessions are revoked when role assignments change (Finding #7)
func (h *Handler) AssignUserRoles(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	targetUserID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_ID", "Invalid user ID.")
		return
	}
	var req struct {
		Assignments []struct {
			RoleID    uuid.UUID  `json:"role_id"`
			ScopeType string     `json:"scope_type"`
			ScopeID   *uuid.UUID `json:"scope_id"`
		} `json:"assignments"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil || len(req.Assignments) == 0 {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "At least one role assignment required.")
		return
	}

	var revokedSessions []string
	var errLastOwner = errors.New("cannot_remove_last_owner")
	var errBadScope = errors.New("invalid_scope_target")

	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		// Validate each scope_id belongs to this organization
		for _, a := range req.Assignments {
			st := a.ScopeType
			if st == "" {
				st = "organization"
			}
			if st == "organization" {
				if a.ScopeID != nil {
					return errBadScope
				}
				continue
			}
			if a.ScopeID == nil {
				return errBadScope
			}
			var tbl string
			switch st {
			case "department":
				tbl = "departments"
			case "team":
				tbl = "teams"
			case "group":
				tbl = "chat_groups"
			default:
				return errBadScope
			}
			var exists bool
			if err := tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM `+tbl+` WHERE organization_id = $1 AND id = $2)`, p.OrgID, *a.ScopeID).Scan(&exists); err != nil || !exists {
				return errBadScope
			}
		}

		// Replace assignments inside tx
		if _, err := tx.Exec(r.Context(), `DELETE FROM user_roles WHERE organization_id = $1 AND user_id = $2`, p.OrgID, targetUserID); err != nil {
			return err
		}
		for _, a := range req.Assignments {
			st := a.ScopeType
			if st == "" {
				st = "organization"
			}
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO user_roles (organization_id, user_id, role_id, scope_type, scope_id, assigned_by)
				VALUES ($1,$2,$3,$4,$5,$6)
			`, p.OrgID, targetUserID, a.RoleID, st, a.ScopeID, p.UserID); err != nil {
				return err
			}
		}

		// Guarantee at least one active organization-scoped Owner remains
		var ownerCount int
		if err := tx.QueryRow(r.Context(), `
			SELECT count(DISTINCT ur.user_id)
			FROM user_roles ur
			JOIN roles r ON r.organization_id = ur.organization_id AND r.id = ur.role_id
			JOIN users u ON u.organization_id = ur.organization_id AND u.id = ur.user_id
			WHERE ur.organization_id = $1
			  AND r.role_key = 'owner'
			  AND ur.scope_type = 'organization'
			  AND u.status = 'active'
		`, p.OrgID).Scan(&ownerCount); err != nil {
			return err
		}
		if ownerCount < 1 {
			return errLastOwner
		}

		// Revoke active sessions of target user so new privileges/demotions apply immediately
		rows, err := tx.Query(r.Context(), `
			UPDATE sessions SET revoked_at = now()
			WHERE organization_id = $1 AND user_id = $2 AND revoked_at IS NULL
			RETURNING id::text
		`, p.OrgID, targetUserID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sid string
			if err := rows.Scan(&sid); err == nil {
				revokedSessions = append(revokedSessions, sid)
			}
		}
		return rows.Err()
	})
	if errors.Is(err, errLastOwner) {
		httpx.Error(w, r, http.StatusConflict, "LAST_OWNER_REQUIRED", "Organization must retain at least one active owner.")
		return
	}
	if errors.Is(err, errBadScope) {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_SCOPE", "scope_id does not exist in caller organization or mismatches scope_type.")
		return
	}
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "ROLE_ASSIGN_FAILED", "Invalid role or scope assignment.")
		return
	}

	if h.Redis != nil {
		for _, sid := range revokedSessions {
			_ = h.Redis.PublishSessionRevoked(r.Context(), sid)
		}
	}
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "rbac.roles_assigned",
		ResourceType: "user", ResourceID: &targetUserID, Outcome: "success", SourceIP: httpx.ClientIP(r),
		Metadata: map[string]any{"count": len(req.Assignments), "sessions_revoked": len(revokedSessions)},
	})
	httpx.JSON(w, http.StatusOK, map[string]any{"status": "updated", "sessions_revoked": len(revokedSessions)})
}
