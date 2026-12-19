package audithttp

import (
	"net/http"
	"strconv"

	"github.com/imai-project/imai/services/api/internal/audit"
	"github.com/imai-project/imai/services/api/internal/auth"
	"github.com/imai-project/imai/services/api/internal/httpx"
)

// Handler exposes HTTP endpoints for querying audit logs while keeping the core
// `internal/audit` package independent of `internal/auth` (prevents import cycles).
type Handler struct {
	Service *audit.Service
}

// ListLogs serves GET /api/v1/audit-logs and deprecated alias GET /api/v1/admin/audit-logs.
// Route protection is enforced by authMW.RequireAuth + authMW.RequirePermission("audit.read", true).
func (h *Handler) ListLogs(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	if p == nil {
		httpx.Error(w, r, http.StatusUnauthorized, "AUTH_REQUIRED", "Authentication required.")
		return
	}
	limit := 50
	if l, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && l > 0 && l <= 100 {
		limit = l
	}
	logs, err := h.Service.List(r.Context(), p.OrgID, r.URL.Query().Get("action"), limit)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to load audit logs.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"audit_logs": logs})
}
