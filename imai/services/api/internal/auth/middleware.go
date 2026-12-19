package auth

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/imai-project/imai/services/api/internal/database"
	"github.com/imai-project/imai/services/api/internal/httpx"
)

// ScopedGrant preserves exact RBAC resource scope from `user_roles` (Finding #8).
type ScopedGrant struct {
	Permission string
	ScopeType  string // organization | department | team | group
	ScopeID    *uuid.UUID
}

type Principal struct {
	UserID      uuid.UUID
	OrgID       uuid.UUID
	SessionID   uuid.UUID
	DeviceID    *uuid.UUID
	MFAVerified bool
	Roles       []string
	Grants      []ScopedGrant
}

// HasPermission checks organization-scoped permission (strictly rejects narrow department/team
// grants when called for org-wide administrative actions — fixes Finding #8!).
func (p *Principal) HasPermission(perm string) bool {
	if p == nil {
		return false
	}
	for _, g := range p.Grants {
		if g.Permission == perm && g.ScopeType == "organization" && g.ScopeID == nil {
			return true
		}
	}
	return false
}

// HasScopedPermission allows either an org-wide grant OR an exact matching resource scope.
func (p *Principal) HasScopedPermission(perm, scopeType string, scopeID uuid.UUID) bool {
	if p == nil {
		return false
	}
	for _, g := range p.Grants {
		if g.Permission != perm {
			continue
		}
		if g.ScopeType == "organization" && g.ScopeID == nil {
			return true
		}
		if g.ScopeType == scopeType && g.ScopeID != nil && *g.ScopeID == scopeID {
			return true
		}
	}
	return false
}

func (p *Principal) HasAnyScopePermission(perm string) bool {
	if p == nil {
		return false
	}
	for _, g := range p.Grants {
		if g.Permission == perm {
			return true
		}
	}
	return false
}

func (p *Principal) IsPrivileged() bool {
	for _, r := range p.Roles {
		if r == "owner" || r == "manager" {
			return true
		}
	}
	return false
}

type principalKey struct{}

func GetPrincipal(ctx context.Context) *Principal {
	p, _ := ctx.Value(principalKey{}).(*Principal)
	return p
}

type Middleware struct {
	Tokens               *TokenManager
	DB                   *database.DB
	RequireMFAPrivileged bool
}

func (m *Middleware) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(hdr, "Bearer ") {
			httpx.Error(w, r, http.StatusUnauthorized, "AUTH_REQUIRED", "Missing bearer token.")
			return
		}
		claims, err := m.Tokens.Parse(strings.TrimPrefix(hdr, "Bearer "))
		if err != nil || claims.Purpose != "" {
			httpx.Error(w, r, http.StatusUnauthorized, "TOKEN_INVALID", "Invalid or expired access token.")
			return
		}

		userID, err1 := uuid.Parse(claims.Subject)
		orgID, err2 := uuid.Parse(claims.OrgID)
		sessionID, err3 := uuid.Parse(claims.SessionID)
		if err1 != nil || err2 != nil || err3 != nil {
			httpx.Error(w, r, http.StatusUnauthorized, "TOKEN_INVALID", "Malformed token identifiers.")
			return
		}

		p := &Principal{
			UserID:      userID,
			OrgID:       orgID,
			SessionID:   sessionID,
			MFAVerified: claims.MFAVerified,
		}
		if claims.DeviceID != "" {
			if did, err := uuid.Parse(claims.DeviceID); err == nil {
				p.DeviceID = &did
			}
		}

		err = m.DB.WithOrgTx(r.Context(), orgID, func(tx pgx.Tx) error {
			var userStatus string
			var deviceStatus *string
			var revokedAt *time.Time
			if err := tx.QueryRow(r.Context(), `
				SELECT u.status, d.status, s.revoked_at
				FROM sessions s
				JOIN users u ON u.organization_id = s.organization_id AND u.id = s.user_id
				LEFT JOIN devices d ON d.organization_id = s.organization_id AND d.id = s.device_id
				WHERE s.organization_id = $1 AND s.id = $2 AND s.user_id = $3 AND s.expires_at > now()
			`, orgID, sessionID, userID).Scan(&userStatus, &deviceStatus, &revokedAt); err != nil {
				return err
			}
			if userStatus != "active" || revokedAt != nil {
				return pgx.ErrNoRows
			}
			// Reject revoked/lost device even if a session row wasn't yet swept (Finding #5)
			if deviceStatus != nil && *deviceStatus != "active" {
				return pgx.ErrNoRows
			}

			rows, err := tx.Query(r.Context(), `
				SELECT DISTINCT r.role_key, p.permission_key, ur.scope_type, ur.scope_id
				FROM user_roles ur
				JOIN roles r ON r.organization_id = ur.organization_id AND r.id = ur.role_id
				LEFT JOIN role_permissions rp ON rp.role_id = r.id
				LEFT JOIN permissions p ON p.id = rp.permission_id
				WHERE ur.organization_id = $1 AND ur.user_id = $2
			`, orgID, userID)
			if err != nil {
				return err
			}
			defer rows.Close()
			seenRole := make(map[string]bool)
			for rows.Next() {
				var rk, scopeType string
				var pk *string
				var scopeID *uuid.UUID
				if err := rows.Scan(&rk, &pk, &scopeType, &scopeID); err != nil {
					return err
				}
				if !seenRole[rk] {
					seenRole[rk] = true
					p.Roles = append(p.Roles, rk)
				}
				if pk != nil {
					p.Grants = append(p.Grants, ScopedGrant{
						Permission: *pk,
						ScopeType:  scopeType,
						ScopeID:    scopeID,
					})
				}
			}
			return rows.Err()
		})
		if err != nil {
			httpx.Error(w, r, http.StatusUnauthorized, "SESSION_REVOKED", "Session is revoked or inactive.")
			return
		}

		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

func (m *Middleware) RequirePermission(perm string, requireMFA bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := GetPrincipal(r.Context())
			if p == nil {
				httpx.Error(w, r, http.StatusUnauthorized, "AUTH_REQUIRED", "Authentication required.")
				return
			}
			if !p.HasPermission(perm) {
				httpx.Error(w, r, http.StatusForbidden, "PERMISSION_DENIED", "Insufficient organization-scoped permission.")
				return
			}
			if (requireMFA || (m.RequireMFAPrivileged && p.IsPrivileged())) && !p.MFAVerified {
				httpx.Error(w, r, http.StatusForbidden, "MFA_REQUIRED", "MFA verification required for privileged actions.")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
