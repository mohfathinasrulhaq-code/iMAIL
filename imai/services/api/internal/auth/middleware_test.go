package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

func TestRequirePermissionEnforcesRBACScopeAndMFA(t *testing.T) {
	mw := &Middleware{RequireMFAPrivileged: true}
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	deptA := uuid.New()
	deptB := uuid.New()

	cases := []struct {
		name       string
		principal  *Principal
		perm       string
		requireMFA bool
		wantStatus int
	}{
		{
			name: "employee cannot create accounts",
			principal: &Principal{
				Roles:  []string{"employee"},
				Grants: []ScopedGrant{{Permission: "messages.send", ScopeType: "organization"}},
			},
			perm:       "users.manage",
			requireMFA: false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "leader cannot run owner backup or roles actions",
			principal: &Principal{
				Roles: []string{"leader"},
				Grants: []ScopedGrant{
					{Permission: "messages.send", ScopeType: "group", ScopeID: &deptA},
					{Permission: "shifts.read", ScopeType: "team", ScopeID: &deptA},
				},
			},
			perm:       "backups.manage",
			requireMFA: true,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "department-scoped users.manage MUST be denied on org-wide endpoint",
			principal: &Principal{
				Roles:       []string{"manager"},
				MFAVerified: true,
				Grants: []ScopedGrant{
					{Permission: "users.manage", ScopeType: "department", ScopeID: &deptA},
				},
			},
			perm:       "users.manage",
			requireMFA: false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "owner without MFA blocked on privileged action",
			principal: &Principal{
				Roles:       []string{"owner"},
				MFAVerified: false,
				Grants:      []ScopedGrant{{Permission: "roles.manage", ScopeType: "organization"}},
			},
			perm:       "roles.manage",
			requireMFA: true,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "owner with org-scoped grant and MFA allowed",
			principal: &Principal{
				Roles:       []string{"owner"},
				MFAVerified: true,
				Grants:      []ScopedGrant{{Permission: "roles.manage", ScopeType: "organization"}},
			},
			perm:       "roles.manage",
			requireMFA: true,
			wantStatus: http.StatusOK,
		},
		{
			name:       "unauthenticated rejected",
			principal:  nil,
			perm:       "users.manage",
			requireMFA: false,
			wantStatus: http.StatusUnauthorized,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/test", nil)
			if tc.principal != nil {
				req = req.WithContext(context.WithValue(req.Context(), principalKey{}, tc.principal))
			}
			rec := httptest.NewRecorder()
			mw.RequirePermission(tc.perm, tc.requireMFA)(okHandler).ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got status %d, want %d", rec.Code, tc.wantStatus)
			}
		})
	}

	// Scoped check: manager for deptA allowed in deptA, denied in deptB, denied globally.
	deptMgr := &Principal{
		Roles:       []string{"manager"},
		MFAVerified: true,
		Grants:      []ScopedGrant{{Permission: "users.manage", ScopeType: "department", ScopeID: &deptA}},
	}
	if !deptMgr.HasScopedPermission("users.manage", "department", deptA) {
		t.Fatal("expected manager to have scoped permission on assigned department A")
	}
	if deptMgr.HasScopedPermission("users.manage", "department", deptB) {
		t.Fatal("expected cross-department permission on department B to be denied")
	}
	if deptMgr.HasPermission("users.manage") {
		t.Fatal("expected narrow department grant to NOT satisfy org-wide HasPermission")
	}
	if !deptMgr.HasAnyScopePermission("users.manage") {
		t.Fatal("expected HasAnyScopePermission to return true when at least one scoped grant exists")
	}
}
