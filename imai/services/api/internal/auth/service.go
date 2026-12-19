package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"

	"github.com/imai-project/imai/services/api/internal/audit"
	"github.com/imai-project/imai/services/api/internal/cache"
	"github.com/imai-project/imai/services/api/internal/database"
	"github.com/imai-project/imai/services/api/internal/httpx"
)

// Constant dummy Argon2id hash used when username does not exist to prevent timing enumeration (Finding #6).
const dummyArgon2Hash = "$argon2id$v=19$m=65536,t=3,p=1$c29tZXJhbmRvbXNhbHQxNg$9G8l2pF1b5kV9qL7wX3rN2mC6tY8zB4vJ1hD5sK0eP0"

type Handler struct {
	DB                   *database.DB
	Redis                *cache.Redis
	Limiter              cache.RateLimiter // Optional test override; defaults to Redis and fails closed if nil.
	Hasher               *PasswordHasher
	Tokens               *TokenManager
	Audit                *audit.Service
	DefaultOrgSlug       string
	RefreshTTL           time.Duration
	AccessTTL            time.Duration
	RequireMFAPrivileged bool
}

func (h *Handler) rateLimiter() cache.RateLimiter {
	if h.Limiter != nil {
		return h.Limiter
	}
	if h.Redis != nil {
		return h.Redis
	}
	return nil
}

// checkRateLimit enforces fail-closed throttling (ADR-017 Finding A):
//   - nil limiter or backend error/timeout => HTTP 503 RATE_LIMITER_UNAVAILABLE
//   - limit exceeded => HTTP 429 RATE_LIMITED with Retry-After
func (h *Handler) checkRateLimit(w http.ResponseWriter, r *http.Request, key string, limit int64, window time.Duration) bool {
	lim := h.rateLimiter()
	if lim == nil {
		httpx.Error(w, r, http.StatusServiceUnavailable, "RATE_LIMITER_UNAVAILABLE", "Rate limiting service unavailable.")
		return false
	}
	allowed, retry, err := lim.AllowRateLimit(r.Context(), key, limit, window)
	if err != nil {
		httpx.Error(w, r, http.StatusServiceUnavailable, "RATE_LIMITER_UNAVAILABLE", "Rate limiting service unavailable.")
		return false
	}
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		httpx.Error(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests. Please retry later.")
		return false
	}
	return true
}

type loginReq struct {
	OrgSlug  string     `json:"org_slug"`
	Username string     `json:"username"`
	Password string     `json:"password"`
	DeviceID *uuid.UUID `json:"device_id"`
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if err := httpx.DecodeJSON(r, &req); err != nil || strings.TrimSpace(req.Username) == "" || req.Password == "" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Valid username and password required.")
		return
	}
	orgSlug := strings.TrimSpace(req.OrgSlug)
	if orgSlug == "" {
		orgSlug = h.DefaultOrgSlug
	}
	clientIP := httpx.ClientIP(r)

	if !h.checkRateLimit(w, r, "rl:login:"+clientIP+":"+strings.ToLower(req.Username), 10, time.Minute) {
		return
	}

	var orgID, userID uuid.UUID
	var passHash, status string
	var mfaEnabled, mustChangePass bool
	var lockedUntil *time.Time
	var failedAttempts int
	// Uses narrow SECURITY DEFINER pre-auth lookup so non-superuser `imai_app` works under FORCE RLS (Finding #1)
	if err := h.DB.Pool.QueryRow(r.Context(), `
		SELECT org_id, user_id, password_hash, status, mfa_enabled,
		       must_change_password, failed_login_attempts, locked_until
		FROM lookup_user_for_login($1, $2)
	`, orgSlug, strings.TrimSpace(req.Username)).Scan(
		&orgID, &userID, &passHash, &status, &mfaEnabled, &mustChangePass, &failedAttempts, &lockedUntil,
	); err != nil {
		// Run dummy Argon2id verification to equalize timing (Finding #6)
		_, _ = h.Hasher.Verify(r.Context(), req.Password, dummyArgon2Hash)
		httpx.Error(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid username or password.")
		return
	}

	if status != "active" {
		_ = h.Audit.Record(r.Context(), audit.Entry{
			OrganizationID: orgID, ActorUserID: &userID, Action: "auth.login",
			ResourceType: "user", ResourceID: &userID, Outcome: "denied", SourceIP: clientIP,
			Metadata: map[string]any{"reason": "account_inactive"},
		})
		httpx.Error(w, r, http.StatusForbidden, "ACCOUNT_INACTIVE", "Account is disabled or suspended.")
		return
	}
	if lockedUntil != nil && lockedUntil.After(time.Now().UTC()) {
		httpx.Error(w, r, http.StatusTooManyRequests, "ACCOUNT_LOCKED", "Account temporarily locked after repeated failures.")
		return
	}

	ok, err := h.Hasher.Verify(r.Context(), req.Password, passHash)
	if err != nil || !ok {
		_ = h.DB.WithOrgTx(r.Context(), orgID, func(tx pgx.Tx) error {
			attempts := failedAttempts + 1
			var lock *time.Time
			if attempts >= 5 {
				t := time.Now().UTC().Add(15 * time.Minute)
				lock = &t
			}
			_, uerr := tx.Exec(r.Context(), `
				UPDATE users SET failed_login_attempts = $2, locked_until = $3
				WHERE organization_id = $1 AND id = $4
			`, orgID, attempts, lock, userID)
			return uerr
		})
		_ = h.Audit.Record(r.Context(), audit.Entry{
			OrganizationID: orgID, ActorUserID: &userID, Action: "auth.login",
			ResourceType: "user", ResourceID: &userID, Outcome: "failure", SourceIP: clientIP,
		})
		httpx.Error(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid username or password.")
		return
	}

	roles, err := h.loadUserRoles(r.Context(), orgID, userID)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to complete login.")
		return
	}
	privileged := false
	for _, rk := range roles {
		if rk == "owner" || rk == "manager" {
			privileged = true
			break
		}
	}

	if mfaEnabled {
		challenge, jti, err := h.Tokens.IssueMFAChallenge(userID, orgID, req.DeviceID)
		if err != nil {
			httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to issue MFA challenge.")
			return
		}
		if err := h.Redis.StoreMFAChallenge(r.Context(), jti, userID.String(), 5*time.Minute); err != nil {
			httpx.Error(w, r, http.StatusServiceUnavailable, "MFA_STORE_UNAVAILABLE", "Unable to persist MFA challenge.")
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]any{
			"mfa_required":         true,
			"mfa_challenge_token":  challenge,
			"must_change_password": mustChangePass,
		})
		return
	}

	if h.RequireMFAPrivileged && privileged {
		resp, err := h.createSessionAndTokens(r.Context(), orgID, userID, req.DeviceID, false, roles, clientIP)
		if err != nil {
			httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Session creation failed.")
			return
		}
		resp["mfa_enrollment_required"] = true
		resp["must_change_password"] = mustChangePass
		httpx.JSON(w, http.StatusOK, resp)
		return
	}

	resp, err := h.createSessionAndTokens(r.Context(), orgID, userID, req.DeviceID, false, roles, clientIP)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Session creation failed.")
		return
	}
	resp["must_change_password"] = mustChangePass
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: orgID, ActorUserID: &userID, Action: "auth.login",
		ResourceType: "user", ResourceID: &userID, Outcome: "success", SourceIP: clientIP,
	})
	httpx.JSON(w, http.StatusOK, resp)
}

// ChangePassword lets an authenticated user change their own password, clears must_change_password,
// records password_changed_at, and revokes all OTHER active sessions (Finding #15).
func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	p := GetPrincipal(r.Context())
	if !h.checkRateLimit(w, r, "rl:pwchange:"+p.UserID.String(), 5, 15*time.Minute) {
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil || req.CurrentPassword == "" || req.NewPassword == "" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "current_password and new_password required.")
		return
	}

	var curHash string
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			SELECT password_hash FROM users WHERE organization_id = $1 AND id = $2
		`, p.OrgID, p.UserID).Scan(&curHash)
	})
	if err != nil {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "User not found.")
		return
	}
	ok, err := h.Hasher.Verify(r.Context(), req.CurrentPassword, curHash)
	if err != nil || !ok {
		httpx.Error(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password is incorrect.")
		return
	}
	newHash, err := h.Hasher.Hash(r.Context(), req.NewPassword)
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "WEAK_PASSWORD", err.Error())
		return
	}

	var revoked []string
	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `
			UPDATE users SET password_hash = $3, must_change_password = false, password_changed_at = now()
			WHERE organization_id = $1 AND id = $2
		`, p.OrgID, p.UserID, newHash); err != nil {
			return err
		}
		rows, err := tx.Query(r.Context(), `
			UPDATE sessions SET revoked_at = now()
			WHERE organization_id = $1 AND user_id = $2 AND id <> $3 AND revoked_at IS NULL
			RETURNING id::text
		`, p.OrgID, p.UserID, p.SessionID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var sid string
			if err := rows.Scan(&sid); err == nil {
				revoked = append(revoked, sid)
			}
		}
		return rows.Err()
	})
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Password update failed.")
		return
	}
	for _, sid := range revoked {
		_ = h.Redis.PublishSessionRevoked(r.Context(), sid)
	}
	if err := h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "auth.password_changed",
		ResourceType: "user", ResourceID: &p.UserID, Outcome: "success", SourceIP: httpx.ClientIP(r),
		Metadata: map[string]any{"other_sessions_revoked": len(revoked)},
	}); err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "AUDIT_FAILURE", "Password changed but audit logging failed; notify administrator.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"status": "password_updated", "other_sessions_revoked": len(revoked)})
}

// EnrollMFA creates a pending (unverified) TOTP secret. If MFA is already enabled,
// requires current password confirmation to prevent silent takeover (Finding #4).
func (h *Handler) EnrollMFA(w http.ResponseWriter, r *http.Request) {
	p := GetPrincipal(r.Context())
	var req struct {
		CurrentPassword string `json:"current_password"`
	}
	// Body optional for initial enrollment when mfa_enabled=false
	if r.Body != nil && r.ContentLength > 0 {
		if err := httpx.DecodeJSON(r, &req); err != nil {
			httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Malformed request payload.")
			return
		}
	}

	var mfaEnabled bool
	var curHash string
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			SELECT mfa_enabled, password_hash FROM users WHERE organization_id = $1 AND id = $2
		`, p.OrgID, p.UserID).Scan(&mfaEnabled, &curHash)
	})
	if err != nil {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "User not found.")
		return
	}
	if mfaEnabled {
		if !h.checkRateLimit(w, r, "rl:mfa_reenroll:"+p.UserID.String(), 5, 15*time.Minute) {
			return
		}
		if req.CurrentPassword == "" {
			httpx.Error(w, r, http.StatusForbidden, "REAUTH_REQUIRED", "current_password is required to re-enroll MFA.")
			return
		}
		ok, verr := h.Hasher.Verify(r.Context(), req.CurrentPassword, curHash)
		if verr != nil || !ok {
			httpx.Error(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Current password verification failed.")
			return
		}
	}

	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "iMAI",
		AccountName: p.UserID.String(),
	})
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to generate TOTP secret.")
		return
	}
	sealed, err := h.Tokens.EncryptSecret([]byte(key.Secret()))
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to protect TOTP secret.")
		return
	}

	var methodID uuid.UUID
	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		// Remove stale unverified pending methods before inserting a fresh pending method
		if _, err := tx.Exec(r.Context(), `
			DELETE FROM user_mfa_methods
			WHERE organization_id = $1 AND user_id = $2 AND verified_at IS NULL
		`, p.OrgID, p.UserID); err != nil {
			return err
		}
		return tx.QueryRow(r.Context(), `
			INSERT INTO user_mfa_methods (organization_id, user_id, method_type, secret_ciphertext, key_version)
			VALUES ($1,$2,'totp',$3,1) RETURNING id
		`, p.OrgID, p.UserID, sealed).Scan(&methodID)
	})
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Could not persist pending MFA enrollment.")
		return
	}

	httpx.JSON(w, http.StatusOK, map[string]any{
		"method_id":   methodID,
		"otpauth_url": key.URL(),
		"message":     "Confirm enrollment via POST /api/v1/auth/mfa/enroll/confirm with a 6-digit TOTP code.",
	})
}

// ConfirmMFAEnrollment (authenticated) validates the pending TOTP secret, replaces any prior
// verified secrets and old recovery codes, enables MFA, and returns fresh MFA-verified tokens (Finding #4).
func (h *Handler) ConfirmMFAEnrollment(w http.ResponseWriter, r *http.Request) {
	p := GetPrincipal(r.Context())
	clientIP := httpx.ClientIP(r)
	if !h.checkRateLimit(w, r, "rl:mfa_confirm:"+p.UserID.String(), 5, 5*time.Minute) {
		return
	}

	var req struct {
		Code string `json:"code"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil || strings.TrimSpace(req.Code) == "" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "6-digit TOTP code is required.")
		return
	}

	recoveryCodes := make([]string, 0, 10)
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var methodID uuid.UUID
		var sealed []byte
		if err := tx.QueryRow(r.Context(), `
			SELECT id, secret_ciphertext FROM user_mfa_methods
			WHERE organization_id = $1 AND user_id = $2 AND method_type = 'totp' AND verified_at IS NULL
			ORDER BY created_at DESC LIMIT 1
		`, p.OrgID, p.UserID).Scan(&methodID, &sealed); err != nil {
			return err
		}
		plain, err := h.Tokens.DecryptSecret(sealed)
		if err != nil || !totp.Validate(strings.TrimSpace(req.Code), string(plain)) {
			return errors.New("invalid_totp")
		}

		// Delete previous verified TOTP methods & old recovery codes before activating the new one
		if _, err := tx.Exec(r.Context(), `
			DELETE FROM user_mfa_methods
			WHERE organization_id = $1 AND user_id = $2 AND id <> $3
		`, p.OrgID, p.UserID, methodID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `
			DELETE FROM user_mfa_recovery_codes WHERE organization_id = $1 AND user_id = $2
		`, p.OrgID, p.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `
			UPDATE user_mfa_methods SET verified_at = now() WHERE organization_id = $1 AND id = $2
		`, p.OrgID, methodID); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `
			UPDATE users SET mfa_enabled = true WHERE organization_id = $1 AND id = $2
		`, p.OrgID, p.UserID); err != nil {
			return err
		}

		for i := 0; i < 10; i++ {
			b := make([]byte, 6)
			if _, err := rand.Read(b); err != nil {
				return err
			}
			code := strings.ToUpper(hex.EncodeToString(b))
			recoveryCodes = append(recoveryCodes, code)
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO user_mfa_recovery_codes (organization_id, user_id, code_hash)
				VALUES ($1,$2,$3)
			`, p.OrgID, p.UserID, HashToken(code)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		httpx.Error(w, r, http.StatusUnauthorized, "MFA_INVALID", "No matching pending TOTP enrollment or invalid code.")
		return
	}

	resp, err := h.createSessionAndTokens(r.Context(), p.OrgID, p.UserID, p.DeviceID, true, p.Roles, clientIP)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Session elevation failed.")
		return
	}
	resp["recovery_codes"] = recoveryCodes
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "auth.mfa_enrolled",
		ResourceType: "user", ResourceID: &p.UserID, Outcome: "success", SourceIP: clientIP,
	})
	httpx.JSON(w, http.StatusOK, resp)
}

// VerifyMFA handles ONLY login-time single-use MFA challenge verification with rate limiting (Finding #4).
func (h *Handler) VerifyMFA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ChallengeToken string `json:"mfa_challenge_token"`
		Code           string `json:"code"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil || strings.TrimSpace(req.ChallengeToken) == "" || strings.TrimSpace(req.Code) == "" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "mfa_challenge_token and code are required.")
		return
	}
	clientIP := httpx.ClientIP(r)
	claims, err := h.Tokens.Parse(req.ChallengeToken)
	if err != nil || claims.Purpose != "mfa_challenge" || claims.ID == "" {
		httpx.Error(w, r, http.StatusUnauthorized, "INVALID_CHALLENGE", "Invalid or expired MFA challenge.")
		return
	}

	// Fail-closed rate limiting per-user AND per-user+IP to defeat IP-rotation brute force (ADR-017 Finding A).
	if !h.checkRateLimit(w, r, "rl:mfa_verify_user:"+claims.Subject, 10, 5*time.Minute) {
		return
	}
	if !h.checkRateLimit(w, r, "rl:mfa_verify:"+claims.Subject+":"+clientIP, 5, 5*time.Minute) {
		return
	}

	// Single-use burn-on-attempt: consume challenge JTI atomically BEFORE TOTP check so
	// stolen challenge tokens cannot be replayed or online-guessed (trade-off: typo requires re-login).
	consumed, cerr := h.Redis.ConsumeMFAChallenge(r.Context(), claims.ID)
	if cerr != nil {
		httpx.Error(w, r, http.StatusServiceUnavailable, "MFA_STORE_UNAVAILABLE", "MFA verification service temporarily unavailable.")
		return
	}
	if !consumed {
		httpx.Error(w, r, http.StatusUnauthorized, "CHALLENGE_REUSED", "MFA challenge already used or expired.")
		return
	}

	userID, err1 := uuid.Parse(claims.Subject)
	orgID, err2 := uuid.Parse(claims.OrgID)
	if err1 != nil || err2 != nil {
		httpx.Error(w, r, http.StatusUnauthorized, "INVALID_CHALLENGE", "Malformed challenge identifiers.")
		return
	}
	var deviceID *uuid.UUID
	if claims.DeviceID != "" {
		if did, err := uuid.Parse(claims.DeviceID); err == nil {
			deviceID = &did
		}
	}

	verified := false
	err = h.DB.WithOrgTx(r.Context(), orgID, func(tx pgx.Tx) error {
		var sealed []byte
		qerr := tx.QueryRow(r.Context(), `
			SELECT secret_ciphertext FROM user_mfa_methods
			WHERE organization_id = $1 AND user_id = $2 AND method_type = 'totp' AND verified_at IS NOT NULL
			ORDER BY verified_at DESC LIMIT 1
		`, orgID, userID).Scan(&sealed)
		if qerr == nil {
			if plain, decErr := h.Tokens.DecryptSecret(sealed); decErr == nil {
				if totp.Validate(strings.TrimSpace(req.Code), string(plain)) {
					verified = true
				}
			}
		}
		if !verified {
			tag, rerr := tx.Exec(r.Context(), `
				UPDATE user_mfa_recovery_codes SET consumed_at = now()
				WHERE organization_id = $1 AND user_id = $2 AND code_hash = $3 AND consumed_at IS NULL
			`, orgID, userID, HashToken(strings.ToUpper(strings.TrimSpace(req.Code))))
			if rerr != nil {
				return rerr
			}
			if tag.RowsAffected() == 1 {
				verified = true
			}
		}
		return nil
	})
	if err != nil || !verified {
		_ = h.Audit.Record(r.Context(), audit.Entry{
			OrganizationID: orgID, ActorUserID: &userID, Action: "auth.mfa_verify",
			ResourceType: "user", ResourceID: &userID, Outcome: "failure", SourceIP: clientIP,
		})
		httpx.Error(w, r, http.StatusUnauthorized, "MFA_INVALID", "Invalid MFA verification code.")
		return
	}

	roles, _ := h.loadUserRoles(r.Context(), orgID, userID)
	resp, err := h.createSessionAndTokens(r.Context(), orgID, userID, deviceID, true, roles, clientIP)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Session creation failed.")
		return
	}
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: orgID, ActorUserID: &userID, Action: "auth.mfa_verified",
		ResourceType: "user", ResourceID: &userID, Outcome: "success", SourceIP: clientIP,
	})
	httpx.JSON(w, http.StatusOK, resp)
}

// Refresh rotates refresh tokens atomically and detects concurrent/replayed reuse (Finding #1 & #5).
func (h *Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil || req.RefreshToken == "" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "refresh_token required.")
		return
	}
	clientIP := httpx.ClientIP(r)
	if !h.checkRateLimit(w, r, "rl:refresh:"+clientIP, 30, time.Minute) {
		return
	}
	hash := HashToken(req.RefreshToken)

	var sessID, orgID, userID, familyID uuid.UUID
	var deviceID *uuid.UUID
	var mfaVerifiedAt, revokedAt *time.Time
	var expiresAt time.Time
	var userStatus string
	var deviceStatus *string
	// Narrow SECURITY DEFINER lookup (Finding #1)
	err := h.DB.Pool.QueryRow(r.Context(), `
		SELECT session_id, org_id, user_id, device_id, token_family_id,
		       mfa_verified_at, revoked_at, expires_at, user_status, device_status
		FROM lookup_session_by_refresh_hash($1)
	`, hash).Scan(&sessID, &orgID, &userID, &deviceID, &familyID, &mfaVerifiedAt, &revokedAt, &expiresAt, &userStatus, &deviceStatus)
	if err != nil {
		httpx.Error(w, r, http.StatusUnauthorized, "REFRESH_INVALID", "Invalid refresh token.")
		return
	}

	revokeFamily := func() {
		_ = h.DB.WithOrgTx(r.Context(), orgID, func(tx pgx.Tx) error {
			_, e := tx.Exec(r.Context(), `
				UPDATE sessions SET revoked_at = now()
				WHERE organization_id = $1 AND token_family_id = $2 AND revoked_at IS NULL
			`, orgID, familyID)
			return e
		})
		_ = h.Redis.PublishSessionRevoked(r.Context(), sessID.String())
		_ = h.Audit.Record(r.Context(), audit.Entry{
			OrganizationID: orgID, ActorUserID: &userID, Action: "auth.refresh_reuse_detected",
			ResourceType: "session_family", ResourceID: &familyID, Outcome: "denied", SourceIP: clientIP,
		})
	}

	if revokedAt != nil {
		revokeFamily()
		httpx.Error(w, r, http.StatusUnauthorized, "REFRESH_REUSED", "Refresh token reuse detected; session family revoked.")
		return
	}
	if userStatus != "active" || (deviceStatus != nil && *deviceStatus != "active") {
		revokeFamily()
		httpx.Error(w, r, http.StatusUnauthorized, "ACCOUNT_OR_DEVICE_INACTIVE", "Account or device is no longer active.")
		return
	}
	if expiresAt.Before(time.Now().UTC()) {
		httpx.Error(w, r, http.StatusUnauthorized, "REFRESH_EXPIRED", "Refresh token expired.")
		return
	}

	newPlain, newHash, err := GenerateOpaqueToken()
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Token generation failed.")
		return
	}
	var newSessID uuid.UUID
	var raceDetected bool
	var ipVal any
	if addr, perr := netip.ParseAddr(clientIP); perr == nil {
		ipVal = addr.String()
	}

	err = h.DB.WithOrgTx(r.Context(), orgID, func(tx pgx.Tx) error {
		// Atomic CAS update: guarantees AT MOST ONE concurrent refresh wins (Finding #5)
		tag, uerr := tx.Exec(r.Context(), `
			UPDATE sessions SET revoked_at = now(), last_used_at = now()
			WHERE organization_id = $1 AND id = $2 AND revoked_at IS NULL
		`, orgID, sessID)
		if uerr != nil {
			return uerr
		}
		if tag.RowsAffected() != 1 {
			raceDetected = true
			return errors.New("refresh_race")
		}
		return tx.QueryRow(r.Context(), `
			INSERT INTO sessions (organization_id, user_id, device_id, token_family_id, refresh_token_hash, mfa_verified_at, source_ip, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id
		`, orgID, userID, deviceID, familyID, newHash, mfaVerifiedAt, ipVal, time.Now().UTC().Add(h.RefreshTTL)).Scan(&newSessID)
	})
	if raceDetected {
		revokeFamily()
		httpx.Error(w, r, http.StatusUnauthorized, "REFRESH_REUSED", "Concurrent refresh reuse detected; session family revoked.")
		return
	}
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Could not rotate session.")
		return
	}
	roles, _ := h.loadUserRoles(r.Context(), orgID, userID)
	access, err := h.Tokens.IssueAccessToken(userID, orgID, newSessID, deviceID, mfaVerifiedAt != nil, roles)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Access token signing failed.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{
		"access_token":       access,
		"refresh_token":      newPlain,
		"expires_in_seconds": int(h.AccessTTL.Seconds()),
	})
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	p := GetPrincipal(r.Context())
	_ = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = now() WHERE organization_id = $1 AND id = $2`, p.OrgID, p.SessionID)
		return err
	})
	_ = h.Redis.PublishSessionRevoked(r.Context(), p.SessionID.String())
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "auth.logout",
		ResourceType: "session", ResourceID: &p.SessionID, Outcome: "success", SourceIP: httpx.ClientIP(r),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) ListSessions(w http.ResponseWriter, r *http.Request) {
	p := GetPrincipal(r.Context())
	targetUser := p.UserID
	if q := r.URL.Query().Get("user_id"); q != "" {
		if !p.HasPermission("devices.manage") {
			httpx.Error(w, r, http.StatusForbidden, "PERMISSION_DENIED", "Cannot inspect other users' sessions.")
			return
		}
		if !p.MFAVerified {
			httpx.Error(w, r, http.StatusForbidden, "MFA_REQUIRED", "MFA required to inspect other users' sessions.")
			return
		}
		parsed, err := uuid.Parse(q)
		if err != nil {
			httpx.Error(w, r, http.StatusBadRequest, "INVALID_ID", "Invalid user_id.")
			return
		}
		targetUser = parsed
	}

	type sessionDTO struct {
		ID          uuid.UUID  `json:"id"`
		DeviceID    *uuid.UUID `json:"device_id,omitempty"`
		SourceIP    *string    `json:"source_ip,omitempty"`
		MFAVerified bool       `json:"mfa_verified"`
		CreatedAt   time.Time  `json:"created_at"`
		ExpiresAt   time.Time  `json:"expires_at"`
		Current     bool       `json:"current"`
	}
	var out []sessionDTO
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `
			SELECT id, device_id, host(source_ip), mfa_verified_at IS NOT NULL, created_at, expires_at
			FROM sessions
			WHERE organization_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > now()
			ORDER BY created_at DESC
		`, p.OrgID, targetUser)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s sessionDTO
			if err := rows.Scan(&s.ID, &s.DeviceID, &s.SourceIP, &s.MFAVerified, &s.CreatedAt, &s.ExpiresAt); err != nil {
				return err
			}
			s.Current = s.ID == p.SessionID
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list sessions.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (h *Handler) RevokeSession(w http.ResponseWriter, r *http.Request) {
	p := GetPrincipal(r.Context())
	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_ID", "Invalid session ID.")
		return
	}

	var rows int64
	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if p.HasPermission("devices.manage") && p.MFAVerified {
			tag, e := tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = now() WHERE organization_id = $1 AND id = $2 AND revoked_at IS NULL`, p.OrgID, id)
			rows = tag.RowsAffected()
			return e
		}
		tag, e := tx.Exec(r.Context(), `UPDATE sessions SET revoked_at = now() WHERE organization_id = $1 AND id = $2 AND user_id = $3 AND revoked_at IS NULL`, p.OrgID, id, p.UserID)
		rows = tag.RowsAffected()
		return e
	})
	if err != nil || rows == 0 {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "Session not found or already revoked.")
		return
	}
	_ = h.Redis.PublishSessionRevoked(r.Context(), id.String())
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "auth.session_revoked",
		ResourceType: "session", ResourceID: &id, Outcome: "success", SourceIP: httpx.ClientIP(r),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) RevokeDevice(w http.ResponseWriter, r *http.Request) {
	p := GetPrincipal(r.Context())
	deviceID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_ID", "Invalid device ID.")
		return
	}

	var updated int64
	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `
			UPDATE devices SET status = 'revoked', revoked_at = now()
			WHERE organization_id = $1 AND id = $2 AND (user_id = $3 OR $4) AND status = 'active'
		`, p.OrgID, deviceID, p.UserID, p.HasPermission("devices.manage") && p.MFAVerified)
		if err != nil {
			return err
		}
		updated = tag.RowsAffected()
		if updated > 0 {
			if _, err := tx.Exec(r.Context(), `
				UPDATE sessions SET revoked_at = now()
				WHERE organization_id = $1 AND device_id = $2 AND revoked_at IS NULL
			`, p.OrgID, deviceID); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `
				UPDATE chat_groups SET removal_pending = true
				WHERE organization_id = $1 AND id IN (
					SELECT DISTINCT group_id FROM device_mls_leaves
					WHERE organization_id = $1 AND device_id = $2 AND removed_epoch IS NULL
				)
			`, p.OrgID, deviceID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil || updated == 0 {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "Device not found.")
		return
	}
	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "device.revoked",
		ResourceType: "device", ResourceID: &deviceID, Outcome: "success", SourceIP: httpx.ClientIP(r),
	})
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) ListMyDevices(w http.ResponseWriter, r *http.Request) {
	p := GetPrincipal(r.Context())
	type devDTO struct {
		ID         uuid.UUID  `json:"id"`
		Label      *string    `json:"device_label,omitempty"`
		Platform   string     `json:"platform"`
		Status     string     `json:"status"`
		EnrolledAt time.Time  `json:"enrolled_at"`
		LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	}
	var out []devDTO
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `
			SELECT id, device_label, platform, status, enrolled_at, last_seen_at
			FROM devices WHERE organization_id = $1 AND user_id = $2 ORDER BY enrolled_at DESC
		`, p.OrgID, p.UserID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d devDTO
			if err := rows.Scan(&d.ID, &d.Label, &d.Platform, &d.Status, &d.EnrolledAt, &d.LastSeenAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list devices.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (h *Handler) createSessionAndTokens(ctx context.Context, orgID, userID uuid.UUID, deviceID *uuid.UUID, mfa bool, roles []string, sourceIP string) (map[string]any, error) {
	refreshPlain, refreshHash, err := GenerateOpaqueToken()
	if err != nil {
		return nil, err
	}
	var sessID uuid.UUID
	var mfaAt *time.Time
	if mfa {
		now := time.Now().UTC()
		mfaAt = &now
	}
	var ipVal any
	if addr, perr := netip.ParseAddr(sourceIP); perr == nil {
		ipVal = addr.String()
	}
	err = h.DB.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE users SET failed_login_attempts = 0, locked_until = NULL, last_login_at = now() WHERE organization_id = $1 AND id = $2`, orgID, userID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			INSERT INTO sessions (organization_id, user_id, device_id, refresh_token_hash, mfa_verified_at, source_ip, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id
		`, orgID, userID, deviceID, refreshHash, mfaAt, ipVal, time.Now().UTC().Add(h.RefreshTTL)).Scan(&sessID)
	})
	if err != nil {
		return nil, err
	}
	access, err := h.Tokens.IssueAccessToken(userID, orgID, sessID, deviceID, mfa, roles)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"access_token":       access,
		"refresh_token":      refreshPlain,
		"expires_in_seconds": int(h.AccessTTL.Seconds()),
		"mfa_required":       false,
	}, nil
}

func (h *Handler) loadUserRoles(ctx context.Context, orgID, userID uuid.UUID) ([]string, error) {
	var roles []string
	err := h.DB.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT r.role_key FROM user_roles ur
			JOIN roles r ON r.organization_id = ur.organization_id AND r.id = ur.role_id
			WHERE ur.organization_id = $1 AND ur.user_id = $2
		`, orgID, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var rk string
			if err := rows.Scan(&rk); err != nil {
				return err
			}
			roles = append(roles, rk)
		}
		return rows.Err()
	})
	return roles, err
}
