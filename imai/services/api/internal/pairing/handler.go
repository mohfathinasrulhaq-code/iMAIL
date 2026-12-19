package pairing

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/imai-project/imai/services/api/internal/audit"
	"github.com/imai-project/imai/services/api/internal/auth"
	"github.com/imai-project/imai/services/api/internal/cache"
	"github.com/imai-project/imai/services/api/internal/database"
	"github.com/imai-project/imai/services/api/internal/httpx"
	"github.com/imai-project/imai/services/api/internal/serverid"
)

type Handler struct {
	DB             *database.DB
	Redis          *cache.Redis
	Limiter        cache.RateLimiter // Optional test override; defaults to Redis and fails closed if nil.
	Identity       *serverid.Identity
	Audit          *audit.Service
	ServerID       uuid.UUID
	DefaultOrgSlug string
	Version        string
	LANBaseURL     string
	RemoteBaseURL  string
}

func (h *Handler) checkRateLimit(w http.ResponseWriter, r *http.Request, key string, limit int64, window time.Duration) bool {
	var lim cache.RateLimiter = h.Limiter
	if lim == nil && h.Redis != nil {
		lim = h.Redis
	}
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

func (h *Handler) Descriptor(w http.ResponseWriter, r *http.Request) {
	var orgID uuid.UUID
	var orgName string
	// Narrow SECURITY DEFINER lookup (Finding #1)
	err := h.DB.Pool.QueryRow(r.Context(), `
		SELECT org_id, org_name FROM lookup_org_descriptor($1)
	`, h.DefaultOrgSlug).Scan(&orgID, &orgName)
	if err != nil {
		httpx.Error(w, r, http.StatusServiceUnavailable, "ORG_NOT_BOOTSTRAPPED", "Server organization not initialized.")
		return
	}
	caps := []string{"pairing", "auth", "mfa_totp", "rbac_scoped", "audit_chain", "encrypted_backups"}
	desc := h.Identity.SignDescriptor(h.ServerID, orgID, orgName, h.Version, h.LANBaseURL, h.RemoteBaseURL, caps)
	w.Header().Set("X-iMAI-Server-Id", h.ServerID.String())
	httpx.JSON(w, http.StatusOK, desc)
}

func (h *Handler) CreatePairing(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	if !h.checkRateLimit(w, r, "rl:pairing_create:"+p.UserID.String(), 20, time.Minute) {
		return
	}
	var req struct {
		IntendedEmployeeID uuid.UUID `json:"intended_employee_id"`
		TokenPurpose       string    `json:"token_purpose"`
		TTLSeconds         int       `json:"ttl_seconds"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil || req.IntendedEmployeeID == uuid.Nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "intended_employee_id required.")
		return
	}
	if req.TokenPurpose == "" {
		req.TokenPurpose = "initial_enroll"
	}
	if req.TokenPurpose != "initial_enroll" && req.TokenPurpose != "add_device" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_PURPOSE", "token_purpose must be initial_enroll or add_device.")
		return
	}
	if req.TTLSeconds == 0 {
		req.TTLSeconds = 600
	}
	if req.TTLSeconds < 60 || req.TTLSeconds > 900 {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_TTL", "ttl_seconds must be between 60 and 900.")
		return
	}

	plainTok, hashTok, err := auth.GenerateOpaqueToken()
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Token generation failed.")
		return
	}
	exp := time.Now().UTC().Add(time.Duration(req.TTLSeconds) * time.Second)
	var pairingID uuid.UUID

	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			INSERT INTO enrollment_tokens (organization_id, token_hash, token_purpose, created_by, intended_employee_id, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6) RETURNING id
		`, p.OrgID, hashTok, req.TokenPurpose, p.UserID, req.IntendedEmployeeID, exp).Scan(&pairingID)
	})
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "EMPLOYEE_NOT_FOUND", "Intended employee does not exist in organization.")
		return
	}

	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "server.pairing_created",
		ResourceType: "enrollment_token", ResourceID: &pairingID, Outcome: "success", SourceIP: httpx.ClientIP(r),
		Metadata: map[string]any{"employee_id": req.IntendedEmployeeID.String(), "purpose": req.TokenPurpose},
	})

	qr := h.Identity.BuildPairingQR(h.ServerID, p.OrgID, h.LANBaseURL, h.RemoteBaseURL, plainTok)
	httpx.JSON(w, http.StatusCreated, map[string]any{
		"pairing_id":           pairingID,
		"intended_employee_id": req.IntendedEmployeeID,
		"token_purpose":        req.TokenPurpose,
		"expires_at":           exp,
		"enrollment_token":     plainTok,
		"qr_payload":           qr,
	})
}

// AcceptEnrollment preserves Phase 0 POST /api/v1/enrollments/accept with:
//   - Redis rate limiting per IP
//   - SECURITY DEFINER lookup (works under FORCE RLS as non-superuser imai_app)
//   - FOR UPDATE row lock preventing concurrent bypass of max_devices_per_user (Finding #12)
func (h *Handler) AcceptEnrollment(w http.ResponseWriter, r *http.Request) {
	clientIP := httpx.ClientIP(r)
	if !h.checkRateLimit(w, r, "rl:enroll:"+clientIP, 10, time.Minute) {
		return
	}

	var req struct {
		Token                 string   `json:"token"`
		DeviceLabel           string   `json:"device_label"`
		Platform              string   `json:"platform"`
		DevicePublicKeyB64    string   `json:"device_public_key_b64"`
		MLSSignatureKeyB64    string   `json:"mls_signature_key_b64"`
		InitialKeyPackagesB64 []string `json:"initial_key_packages_b64"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil || req.Token == "" || (req.Platform != "android" && req.Platform != "ios") {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Valid enrollment token and platform required.")
		return
	}
	devKey, err1 := base64.StdEncoding.DecodeString(req.DevicePublicKeyB64)
	mlsKey, err2 := base64.StdEncoding.DecodeString(req.MLSSignatureKeyB64)
	if err1 != nil || err2 != nil || len(devKey) < 32 || len(mlsKey) < 32 {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_KEY", "Device and MLS public keys must be valid base64.")
		return
	}

	tokHash := auth.HashToken(req.Token)
	var tokID, orgID, empID uuid.UUID
	var consumedAt, revokedAt *time.Time
	var expiresAt time.Time
	if err := h.DB.Pool.QueryRow(r.Context(), `
		SELECT token_id, org_id, intended_employee_id, expires_at, consumed_at, revoked_at
		FROM lookup_enrollment_token_by_hash($1)
	`, tokHash).Scan(&tokID, &orgID, &empID, &expiresAt, &consumedAt, &revokedAt); err != nil {
		httpx.Error(w, r, http.StatusUnauthorized, "TOKEN_INVALID", "Enrollment token not recognized.")
		return
	}
	if consumedAt != nil || revokedAt != nil || expiresAt.Before(time.Now().UTC()) {
		httpx.Error(w, r, http.StatusUnauthorized, "TOKEN_EXPIRED", "Enrollment token expired or already consumed.")
		return
	}

	var deviceID, userID uuid.UUID
	err := h.DB.WithOrgTx(r.Context(), orgID, func(tx pgx.Tx) error {
		// Row-lock employee to serialize concurrent enrollments for the same user (Finding #12)
		if err := tx.QueryRow(r.Context(), `
			SELECT user_id FROM employees
			WHERE organization_id = $1 AND id = $2
			FOR UPDATE
		`, orgID, empID).Scan(&userID); err != nil {
			return err
		}

		var activeCount, maxDevices int
		if err := tx.QueryRow(r.Context(), `
			SELECT count(*) FROM devices WHERE organization_id = $1 AND user_id = $2 AND status = 'active'
		`, orgID, userID).Scan(&activeCount); err != nil {
			return err
		}
		if err := tx.QueryRow(r.Context(), `
			SELECT max_devices_per_user FROM organization_settings WHERE organization_id = $1
		`, orgID).Scan(&maxDevices); err != nil {
			return err
		}
		if maxDevices < 1 {
			maxDevices = 2
		}
		if activeCount >= maxDevices {
			return pgx.ErrTooManyRows
		}

		tag, err := tx.Exec(r.Context(), `
			UPDATE enrollment_tokens SET consumed_at = now()
			WHERE organization_id = $1 AND id = $2 AND consumed_at IS NULL AND revoked_at IS NULL
		`, orgID, tokID)
		if err != nil || tag.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}

		if err := tx.QueryRow(r.Context(), `
			INSERT INTO devices (organization_id, user_id, device_label, platform, device_public_key, mls_signature_key)
			VALUES ($1,$2,$3,$4,$5,$6) RETURNING id
		`, orgID, userID, req.DeviceLabel, req.Platform, devKey, mlsKey).Scan(&deviceID); err != nil {
			return err
		}

		for _, kpB64 := range req.InitialKeyPackagesB64 {
			kp, err := base64.StdEncoding.DecodeString(kpB64)
			if err != nil {
				return err
			}
			if len(kp) == 0 {
				return errors.New("empty_key_package")
			}
			sum := sha256.Sum256(kp)
			if _, err := tx.Exec(r.Context(), `
				INSERT INTO crypto_key_packages (organization_id, user_id, device_id, cipher_suite, key_package, package_hash)
				VALUES ($1,$2,$3,'pending_phase0_suite',$4,$5)
				ON CONFLICT (device_id, package_hash) DO NOTHING
			`, orgID, userID, deviceID, kp, sum[:]); err != nil {
				return err
			}
		}
		return nil
	})
	if err == pgx.ErrTooManyRows {
		httpx.Error(w, r, http.StatusConflict, "DEVICE_LIMIT_REACHED", "Maximum active devices reached for employee.")
		return
	}
	if err != nil {
		httpx.Error(w, r, http.StatusUnauthorized, "ENROLLMENT_FAILED", "Could not complete enrollment.")
		return
	}

	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: orgID, ActorUserID: &userID, Action: "device.enrolled",
		ResourceType: "device", ResourceID: &deviceID, Outcome: "success", SourceIP: clientIP,
		Metadata: map[string]any{"platform": req.Platform},
	})
	httpx.JSON(w, http.StatusCreated, map[string]any{
		"device_id": deviceID,
		"user_id":   userID,
		"org_id":    orgID,
		"server_id": h.ServerID,
	})
}
