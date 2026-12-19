package employees

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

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
	DB     *database.DB
	Redis  *cache.Redis
	Hasher *auth.PasswordHasher
	Audit  *audit.Service
}

type EmployeeDTO struct {
	ID               uuid.UUID  `json:"id"`
	UserID           *uuid.UUID `json:"user_id,omitempty"`
	EmployeeCode     string     `json:"employee_code"`
	FullName         string     `json:"full_name"`
	DepartmentID     *uuid.UUID `json:"department_id,omitempty"`
	TeamID           *uuid.UUID `json:"team_id,omitempty"`
	PositionID       *uuid.UUID `json:"position_id,omitempty"`
	EmploymentStatus string     `json:"employment_status"`
	AccountStatus    *string    `json:"account_status,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

func (h *Handler) Me(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	var dto EmployeeDTO
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			SELECT e.id, e.user_id, e.employee_code, e.full_name, e.department_id, e.team_id,
			       e.position_id, e.employment_status, u.status, e.created_at, e.updated_at
			FROM employees e
			LEFT JOIN users u ON u.organization_id = e.organization_id AND u.id = e.user_id
			WHERE e.organization_id = $1 AND e.user_id = $2
		`, p.OrgID, p.UserID).Scan(&dto.ID, &dto.UserID, &dto.EmployeeCode, &dto.FullName,
			&dto.DepartmentID, &dto.TeamID, &dto.PositionID, &dto.EmploymentStatus,
			&dto.AccountStatus, &dto.CreatedAt, &dto.UpdatedAt)
	})
	if err != nil {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "Employee profile not found.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{
		"profile":     dto,
		"roles":       p.Roles,
		"mfa_session": p.MFAVerified,
	})
}

func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	limit := 50
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 && l <= 100 {
		limit = l
	}
	statusFilter := strings.TrimSpace(r.URL.Query().Get("status"))

	var out []EmployeeDTO
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var rows pgx.Rows
		var err error
		if statusFilter != "" {
			rows, err = tx.Query(r.Context(), `
				SELECT e.id, e.user_id, e.employee_code, e.full_name, e.department_id, e.team_id,
				       e.position_id, e.employment_status, u.status, e.created_at, e.updated_at
				FROM employees e
				LEFT JOIN users u ON u.organization_id = e.organization_id AND u.id = e.user_id
				WHERE e.organization_id = $1 AND e.employment_status = $2
				ORDER BY e.created_at DESC LIMIT $3
			`, p.OrgID, statusFilter, limit)
		} else {
			rows, err = tx.Query(r.Context(), `
				SELECT e.id, e.user_id, e.employee_code, e.full_name, e.department_id, e.team_id,
				       e.position_id, e.employment_status, u.status, e.created_at, e.updated_at
				FROM employees e
				LEFT JOIN users u ON u.organization_id = e.organization_id AND u.id = e.user_id
				WHERE e.organization_id = $1
				ORDER BY e.created_at DESC LIMIT $2
			`, p.OrgID, limit)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d EmployeeDTO
			if err := rows.Scan(&d.ID, &d.UserID, &d.EmployeeCode, &d.FullName, &d.DepartmentID,
				&d.TeamID, &d.PositionID, &d.EmploymentStatus, &d.AccountStatus, &d.CreatedAt, &d.UpdatedAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list employees.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"employees": out})
}

func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	empID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_ID", "Invalid employee ID.")
		return
	}
	var d EmployeeDTO
	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			SELECT e.id, e.user_id, e.employee_code, e.full_name, e.department_id, e.team_id,
			       e.position_id, e.employment_status, u.status, e.created_at, e.updated_at
			FROM employees e
			LEFT JOIN users u ON u.organization_id = e.organization_id AND u.id = e.user_id
			WHERE e.organization_id = $1 AND e.id = $2
		`, p.OrgID, empID).Scan(&d.ID, &d.UserID, &d.EmployeeCode, &d.FullName, &d.DepartmentID,
			&d.TeamID, &d.PositionID, &d.EmploymentStatus, &d.AccountStatus, &d.CreatedAt, &d.UpdatedAt)
	})
	if err != nil {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "Employee not found.")
		return
	}
	if !p.HasPermission("users.manage") && (d.UserID == nil || *d.UserID != p.UserID) {
		httpx.Error(w, r, http.StatusForbidden, "PERMISSION_DENIED", "Insufficient permission.")
		return
	}
	httpx.JSON(w, http.StatusOK, d)
}

// Create enforces strict anti-escalation: callers without `roles.manage` can ONLY assign
// `employee` or `leader` AND only if every permission in that role is a subset of caller's own.
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	var req struct {
		Username        string     `json:"username"`
		InitialPassword string     `json:"initial_password"`
		EmployeeCode    string     `json:"employee_code"`
		FullName        string     `json:"full_name"`
		DepartmentID    *uuid.UUID `json:"department_id"`
		TeamID          *uuid.UUID `json:"team_id"`
		PositionID      *uuid.UUID `json:"position_id"`
		RoleKey         string     `json:"role_key"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil ||
		strings.TrimSpace(req.Username) == "" ||
		strings.TrimSpace(req.EmployeeCode) == "" ||
		strings.TrimSpace(req.FullName) == "" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "username, employee_code, and full_name required.")
		return
	}
	roleKey := strings.ToLower(strings.TrimSpace(req.RoleKey))
	if roleKey == "" {
		roleKey = "employee"
	}
	if !p.HasPermission("roles.manage") && roleKey != "employee" && roleKey != "leader" {
		httpx.Error(w, r, http.StatusForbidden, "ROLE_ESCALATION_DENIED", "Callers without roles.manage may only assign employee or leader roles.")
		return
	}

	hash, err := h.Hasher.Hash(r.Context(), req.InitialPassword)
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "WEAK_PASSWORD", err.Error())
		return
	}

	var errRoleMissing = errors.New("role_not_found")
	var errEscalation = errors.New("role_exceeds_caller_permissions")

	var userID, empID uuid.UUID
	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		// Verify role exists AND does not grant permissions exceeding caller's own (Finding #7)
		var roleID uuid.UUID
		if err := tx.QueryRow(r.Context(), `
			SELECT id FROM roles WHERE organization_id = $1 AND role_key = $2
		`, p.OrgID, roleKey).Scan(&roleID); err != nil {
			return errRoleMissing
		}
		if !p.HasPermission("roles.manage") {
			rows, err := tx.Query(r.Context(), `
				SELECT perm.permission_key
				FROM role_permissions rp
				JOIN permissions perm ON perm.id = rp.permission_id
				WHERE rp.role_id = $1
			`, roleID)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var pk string
				if err := rows.Scan(&pk); err != nil {
					return err
				}
				if !p.HasPermission(pk) {
					return errEscalation
				}
			}
		}

		if err := tx.QueryRow(r.Context(), `
			INSERT INTO users (organization_id, username, password_hash, status, must_change_password)
			VALUES ($1,$2,$3,'active',true) RETURNING id
		`, p.OrgID, strings.TrimSpace(req.Username), hash).Scan(&userID); err != nil {
			return err
		}
		if err := tx.QueryRow(r.Context(), `
			INSERT INTO employees (organization_id, user_id, employee_code, full_name, department_id, team_id, position_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id
		`, p.OrgID, userID, strings.TrimSpace(req.EmployeeCode), strings.TrimSpace(req.FullName),
			req.DepartmentID, req.TeamID, req.PositionID).Scan(&empID); err != nil {
			return err
		}
		tag, err := tx.Exec(r.Context(), `
			INSERT INTO user_roles (organization_id, user_id, role_id, scope_type, assigned_by)
			VALUES ($1,$2,$3,'organization',$4)
		`, p.OrgID, userID, roleID, p.UserID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errRoleMissing
		}
		return nil
	})
	if errors.Is(err, errEscalation) {
		httpx.Error(w, r, http.StatusForbidden, "ROLE_ESCALATION_DENIED", "Requested role contains permissions beyond caller authority.")
		return
	}
	if errors.Is(err, errRoleMissing) {
		httpx.Error(w, r, http.StatusBadRequest, "ROLE_NOT_FOUND", "Specified role_key does not exist in organization.")
		return
	}
	if err != nil {
		httpx.Error(w, r, http.StatusConflict, "CREATE_FAILED", "Could not create employee (duplicate username/code or invalid FK).")
		return
	}
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "employee.created",
		ResourceType: "employee", ResourceID: &empID, Outcome: "success", SourceIP: httpx.ClientIP(r),
		Metadata: map[string]any{"employee_code": req.EmployeeCode, "role_key": roleKey},
	})
	httpx.JSON(w, http.StatusCreated, map[string]any{
		"id":            empID,
		"user_id":       userID,
		"employee_code": req.EmployeeCode,
		"role_key":      roleKey,
	})
}

func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	empID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_ID", "Invalid employee ID.")
		return
	}
	var req struct {
		FullName         *string    `json:"full_name"`
		DepartmentID     *uuid.UUID `json:"department_id"`
		TeamID           *uuid.UUID `json:"team_id"`
		PositionID       *uuid.UUID `json:"position_id"`
		EmploymentStatus *string    `json:"employment_status"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Malformed payload.")
		return
	}

	var rows int64
	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `
			UPDATE employees
			SET full_name = COALESCE($3, full_name),
			    department_id = COALESCE($4, department_id),
			    team_id = COALESCE($5, team_id),
			    position_id = COALESCE($6, position_id),
			    employment_status = COALESCE($7, employment_status)
			WHERE organization_id = $1 AND id = $2
		`, p.OrgID, empID, req.FullName, req.DepartmentID, req.TeamID, req.PositionID, req.EmploymentStatus)
		rows = tag.RowsAffected()
		return err
	})
	if err != nil || rows == 0 {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "Employee not found or invalid values.")
		return
	}
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "employee.updated",
		ResourceType: "employee", ResourceID: &empID, Outcome: "success", SourceIP: httpx.ClientIP(r),
	})
	httpx.JSON(w, http.StatusOK, map[string]any{"status": "updated"})
}

func (h *Handler) Deactivate(w http.ResponseWriter, r *http.Request) {
	h.setAccountState(w, r, "disabled", "terminated", "employee.deactivated", true)
}

func (h *Handler) Suspend(w http.ResponseWriter, r *http.Request) {
	h.setAccountState(w, r, "suspended", "leave", "employee.suspended", false)
}

func (h *Handler) Reactivate(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	empID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_ID", "Invalid employee ID.")
		return
	}
	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var userID uuid.UUID
		if err := tx.QueryRow(r.Context(), `
			UPDATE employees SET employment_status = 'active'
			WHERE organization_id = $1 AND id = $2 RETURNING user_id
		`, p.OrgID, empID).Scan(&userID); err != nil {
			return err
		}
		_, err := tx.Exec(r.Context(), `
			UPDATE users SET status = 'active', failed_login_attempts = 0, locked_until = NULL
			WHERE organization_id = $1 AND id = $2
		`, p.OrgID, userID)
		return err
	})
	if err != nil {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "Employee not found.")
		return
	}
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "employee.reactivated",
		ResourceType: "employee", ResourceID: &empID, Outcome: "success", SourceIP: httpx.ClientIP(r),
	})
	httpx.JSON(w, http.StatusOK, map[string]any{"status": "active"})
}

func (h *Handler) setAccountState(w http.ResponseWriter, r *http.Request, userStatus, empStatus, auditAction string, revokeDevices bool) {
	p := auth.GetPrincipal(r.Context())
	empID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_ID", "Invalid employee ID.")
		return
	}
	var sessionIDs []string
	var devicesRevoked int64
	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var userID uuid.UUID
		if err := tx.QueryRow(r.Context(), `
			UPDATE employees SET employment_status = $3
			WHERE organization_id = $1 AND id = $2 RETURNING user_id
		`, p.OrgID, empID, empStatus).Scan(&userID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `
			UPDATE users SET status = $3 WHERE organization_id = $1 AND id = $2
		`, p.OrgID, userID, userStatus); err != nil {
			return err
		}
		if revokeDevices {
			dtag, derr := tx.Exec(r.Context(), `
				UPDATE devices SET status = 'revoked', revoked_at = now()
				WHERE organization_id = $1 AND user_id = $2 AND status = 'active'
			`, p.OrgID, userID)
			if derr != nil {
				return derr
			}
			devicesRevoked = dtag.RowsAffected()
		}
		rows, err := tx.Query(r.Context(), `
			UPDATE sessions SET revoked_at = now()
			WHERE organization_id = $1 AND user_id = $2 AND revoked_at IS NULL
			RETURNING id::text
		`, p.OrgID, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sid string
			if err := rows.Scan(&sid); err == nil {
				sessionIDs = append(sessionIDs, sid)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		_, err = tx.Exec(r.Context(), `
			UPDATE chat_groups SET removal_pending = true
			WHERE organization_id = $1 AND id IN (
				SELECT DISTINCT group_id FROM group_members
				WHERE organization_id = $1 AND user_id = $2 AND left_at IS NULL
			)
		`, p.OrgID, userID)
		return err
	})
	if err != nil {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "Employee not found.")
		return
	}
	if h.Redis != nil {
		for _, sid := range sessionIDs {
			_ = h.Redis.PublishSessionRevoked(r.Context(), sid)
		}
	}
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: auditAction,
		ResourceType: "employee", ResourceID: &empID, Outcome: "success", SourceIP: httpx.ClientIP(r),
		Metadata: map[string]any{"sessions_revoked": len(sessionIDs), "devices_revoked": devicesRevoked},
	})
	httpx.JSON(w, http.StatusOK, map[string]any{
		"status":           userStatus,
		"sessions_revoked": len(sessionIDs),
		"devices_revoked":  devicesRevoked,
	})
}
