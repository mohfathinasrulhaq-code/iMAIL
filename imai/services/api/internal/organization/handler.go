package organization

import (
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/imai-project/imai/services/api/internal/audit"
	"github.com/imai-project/imai/services/api/internal/auth"
	"github.com/imai-project/imai/services/api/internal/database"
	"github.com/imai-project/imai/services/api/internal/httpx"
)

type Handler struct {
	DB    *database.DB
	Audit *audit.Service
}

func (h *Handler) GetOrganization(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	var id uuid.UUID
	var slug, name, tz, status string
	var retDays, activeDays, cooldown, maxDevices int
	var defaultMaxAtt, maxAtt int64
	var requireMFA, allowPush bool

	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			SELECT o.id, o.slug, o.name, o.timezone, o.status,
			       s.retention_days, s.active_chat_days, s.message_cooldown_seconds,
			       s.default_max_attachment_bytes, s.max_attachment_bytes,
			       s.max_devices_per_user, s.require_mfa_privileged, s.allow_push_notifications
			FROM organizations o
			JOIN organization_settings s ON s.organization_id = o.id
			WHERE o.id = $1
		`, p.OrgID).Scan(&id, &slug, &name, &tz, &status,
			&retDays, &activeDays, &cooldown, &defaultMaxAtt, &maxAtt, &maxDevices, &requireMFA, &allowPush)
	})
	if err != nil {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "Organization not found.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{
		"id":                           id,
		"slug":                         slug,
		"name":                         name,
		"timezone":                     tz,
		"status":                       status,
		"retention_days":               retDays,
		"active_chat_days":             activeDays,
		"message_cooldown_seconds":     cooldown,
		"default_max_attachment_bytes": defaultMaxAtt,
		"max_attachment_bytes":         maxAtt,
		"max_devices_per_user":         maxDevices,
		"require_mfa_privileged":       requireMFA,
		"allow_push_notifications":     allowPush,
	})
}

func (h *Handler) UpdateOrganization(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	var req struct {
		Name                      *string `json:"name"`
		Timezone                  *string `json:"timezone"`
		RetentionDays             *int    `json:"retention_days"`
		MessageCooldownSeconds    *int    `json:"message_cooldown_seconds"`
		DefaultMaxAttachmentBytes *int64  `json:"default_max_attachment_bytes"`
		MaxDevicesPerUser         *int    `json:"max_devices_per_user"`
		RequireMFAPrivileged      *bool   `json:"require_mfa_privileged"`
		AllowPushNotifications    *bool   `json:"allow_push_notifications"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Malformed request payload.")
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) == "" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_POLICY", "name cannot be empty.")
		return
	}
	if req.Timezone != nil && strings.TrimSpace(*req.Timezone) == "" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_POLICY", "timezone cannot be empty.")
		return
	}
	if req.RetentionDays != nil && *req.RetentionDays < 1 {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_POLICY", "retention_days must be >= 1.")
		return
	}
	if req.MessageCooldownSeconds != nil && *req.MessageCooldownSeconds < 0 {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_POLICY", "message_cooldown_seconds must be >= 0.")
		return
	}
	if req.DefaultMaxAttachmentBytes != nil && (*req.DefaultMaxAttachmentBytes < 1 || *req.DefaultMaxAttachmentBytes > 786432000) {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_POLICY", "Attachment size limit must be between 1 and 786432000 bytes.")
		return
	}
	if req.MaxDevicesPerUser != nil && (*req.MaxDevicesPerUser < 1 || *req.MaxDevicesPerUser > 10) {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_POLICY", "max_devices_per_user must be between 1 and 10.")
		return
	}

	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if req.Name != nil || req.Timezone != nil {
			if _, err := tx.Exec(r.Context(), `
				UPDATE organizations
				SET name = COALESCE($2, name), timezone = COALESCE($3, timezone)
				WHERE id = $1
			`, p.OrgID, req.Name, req.Timezone); err != nil {
				return err
			}
		}
		_, err := tx.Exec(r.Context(), `
			UPDATE organization_settings
			SET retention_days = COALESCE($2, retention_days),
			    message_cooldown_seconds = COALESCE($3, message_cooldown_seconds),
			    default_max_attachment_bytes = COALESCE($4, default_max_attachment_bytes),
			    max_devices_per_user = COALESCE($5, max_devices_per_user),
			    require_mfa_privileged = COALESCE($6, require_mfa_privileged),
			    allow_push_notifications = COALESCE($7, allow_push_notifications)
			WHERE organization_id = $1
		`, p.OrgID, req.RetentionDays, req.MessageCooldownSeconds, req.DefaultMaxAttachmentBytes,
			req.MaxDevicesPerUser, req.RequireMFAPrivileged, req.AllowPushNotifications)
		return err
	})
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "UPDATE_FAILED", "Could not update organization settings.")
		return
	}
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "organization.updated",
		ResourceType: "organization", ResourceID: &p.OrgID, Outcome: "success", SourceIP: httpx.ClientIP(r),
	})
	httpx.JSON(w, http.StatusOK, map[string]any{"status": "updated"})
}

func (h *Handler) ListDepartments(w http.ResponseWriter, r *http.Request) {
	h.listSimple(w, r, "SELECT id, name, created_at FROM departments WHERE organization_id = $1 ORDER BY name", "departments")
}

func (h *Handler) CreateDepartment(w http.ResponseWriter, r *http.Request) {
	h.createSimple(w, r, "department", "INSERT INTO departments (organization_id, name) VALUES ($1,$2) RETURNING id")
}

func (h *Handler) ListPositions(w http.ResponseWriter, r *http.Request) {
	h.listSimple(w, r, "SELECT id, title, created_at FROM positions WHERE organization_id = $1 ORDER BY title", "positions")
}

func (h *Handler) CreatePosition(w http.ResponseWriter, r *http.Request) {
	h.createSimple(w, r, "position", "INSERT INTO positions (organization_id, title) VALUES ($1,$2) RETURNING id")
}

func (h *Handler) ListTeams(w http.ResponseWriter, r *http.Request) {
	h.listSimple(w, r, "SELECT id, name, created_at FROM teams WHERE organization_id = $1 ORDER BY name", "teams")
}

func (h *Handler) CreateTeam(w http.ResponseWriter, r *http.Request) {
	h.createSimple(w, r, "team", "INSERT INTO teams (organization_id, name) VALUES ($1,$2) RETURNING id")
}

func (h *Handler) listSimple(w http.ResponseWriter, r *http.Request, query, key string) {
	p := auth.GetPrincipal(r.Context())
	type item struct {
		ID        uuid.UUID `json:"id"`
		Name      string    `json:"name"`
		CreatedAt time.Time `json:"created_at"`
	}
	var out []item
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), query, p.OrgID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.ID, &it.Name, &it.CreatedAt); err != nil {
				return err
			}
			out = append(out, it)
		}
		return rows.Err()
	})
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Query failed.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{key: out})
}

func (h *Handler) createSimple(w http.ResponseWriter, r *http.Request, resource, insertSQL string) {
	p := auth.GetPrincipal(r.Context())
	var req struct {
		Name string `json:"name"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "name is required.")
		return
	}
	var id uuid.UUID
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), insertSQL, p.OrgID, strings.TrimSpace(req.Name)).Scan(&id)
	})
	if err != nil {
		httpx.Error(w, r, http.StatusConflict, "CREATE_FAILED", "Could not create "+resource+" (possible duplicate).")
		return
	}
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: resource + ".created",
		ResourceType: resource, ResourceID: &id, Outcome: "success", SourceIP: httpx.ClientIP(r),
	})
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id, "name": strings.TrimSpace(req.Name)})
}
