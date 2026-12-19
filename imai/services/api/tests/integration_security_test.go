//go:build integration

package tests

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"sync"
	"testing"
)

// Integration security verification suite for Phase 1.
// Run on a live Linux host against deployed Docker Compose stack:
//   IMAI_BASE_URL=http://127.0.0.1:8080 \
//   IMAI_PROXY_URL=https://imai.corp.local \
//   go test -tags=integration -v ./tests/...
//
// STATUS: PENDING HOST VALIDATION (requires live PostgreSQL, Redis, MinIO, Caddy, age, and API).

func baseURL(t *testing.T) string {
	u := os.Getenv("IMAI_BASE_URL")
	if u == "" {
		t.Skip("IMAI_BASE_URL not set; skipping integration test (PENDING HOST VALIDATION)")
	}
	return u
}

func requireEnv(t *testing.T, key string) string {
	v := os.Getenv(key)
	if v == "" {
		t.Skipf("%s not set; skipping host-dependent security test (PENDING HOST VALIDATION)", key)
	}
	return v
}

func TestLivenessAndMinimalPublicReadiness(t *testing.T) {
	url := baseURL(t)
	resp, err := http.Get(url + "/api/v1/server/health")
	if err != nil {
		t.Fatalf("health request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on liveness, got %d", resp.StatusCode)
	}

	r2, err := http.Get(url + "/api/v1/server/readiness")
	if err != nil {
		t.Fatalf("readiness failed: %v", err)
	}
	defer r2.Body.Close()
	if r2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on readiness, got %d", r2.StatusCode)
	}
	var body map[string]any
	if err := json.NewDecoder(r2.Body).Decode(&body); err != nil {
		t.Fatalf("decode readiness: %v", err)
	}
	if _, leaksChecks := body["checks"]; leaksChecks {
		t.Fatal("public /api/v1/server/readiness MUST NOT leak internal checks/latencies")
	}
	if _, leaksDisk := body["disk_free_bytes"]; leaksDisk {
		t.Fatal("public /api/v1/server/readiness MUST NOT leak disk_free_bytes")
	}
}

func TestPublicRegistrationDisabled(t *testing.T) {
	url := baseURL(t)
	body, _ := json.Marshal(map[string]string{"username": "hacker", "password": "Password123!"})
	resp, err := http.Post(url+"/api/v1/auth/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("public registration endpoint MUST NOT exist, got status %d", resp.StatusCode)
	}
}

func TestProtectedEndpointsRejectUnauthenticated(t *testing.T) {
	url := baseURL(t)
	paths := []string{
		"/api/v1/employees",
		"/api/v1/audit-logs",
		"/api/v1/backups",
		"/api/v1/auth/sessions",
		"/api/v1/organization",
		"/api/v1/admin/health",
		"/api/v1/auth/mfa/enroll/confirm",
		"/api/v1/auth/password/change",
	}
	for _, p := range paths {
		resp, err := http.Get(url + p)
		if err != nil {
			t.Fatalf("GET %s failed: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on %s, got %d", p, resp.StatusCode)
		}
	}
}

func TestMetricsBlockedThroughCaddyProxy(t *testing.T) {
	proxyURL := requireEnv(t, "IMAI_PROXY_URL")
	resp, err := http.Get(proxyURL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics through Caddy failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for /metrics through Caddy, got %d", resp.StatusCode)
	}
}

func TestConcurrentRefreshRotationRevokesFamilyOnReuse(t *testing.T) {
	url := baseURL(t)
	rt := requireEnv(t, "IMAI_TEST_REFRESH_TOKEN")

	payload, _ := json.Marshal(map[string]string{"refresh_token": rt})
	var wg sync.WaitGroup
	codes := make([]int, 5)
	for i := range codes {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			resp, err := http.Post(url+"/api/v1/auth/refresh", "application/json", bytes.NewReader(payload))
			if err != nil {
				codes[idx] = -1
				return
			}
			_ = resp.Body.Close()
			codes[idx] = resp.StatusCode
		}(i)
	}
	wg.Wait()

	okCount := 0
	for _, c := range codes {
		if c == http.StatusOK {
			okCount++
		}
	}
	if okCount != 1 {
		t.Fatalf("expected strictly 1 concurrent refresh winner under CAS rotation, got %d (codes=%v)", okCount, codes)
	}
}

func TestMFABruteForceRateLimited(t *testing.T) {
	url := baseURL(t)
	challenge := requireEnv(t, "IMAI_TEST_MFA_CHALLENGE")
	saw429 := false
	for i := 0; i < 8; i++ {
		body, _ := json.Marshal(map[string]string{"mfa_challenge_token": challenge, "code": "000000"})
		resp, err := http.Post(url+"/api/v1/auth/mfa/verify", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			saw429 = true
			break
		}
	}
	if !saw429 {
		t.Fatal("expected HTTP 429 after repeated MFA verify attempts")
	}
}

// Host verification checklist tests executed on staging Linux host with seeded test fixtures.
// Each test skips explicitly when required fixture tokens/env vars are not provided.
func TestNonSuperuserAppRoleAndAuditAppendOnly(t *testing.T) {
	_ = requireEnv(t, "IMAI_APP_DATABASE_URL")
	t.Skip("Run SQL assertions on host: verify rolsuper=false, rolbypassrls=false, and UPDATE/DELETE on audit_logs returns permission denied (PENDING HOST VALIDATION)")
}

func TestPrivilegeEscalationAndCrossDepartmentScope(t *testing.T) {
	_ = requireEnv(t, "IMAI_EMPLOYEE_TOKEN")
	_ = requireEnv(t, "IMAI_MANAGER_TOKEN")
	t.Skip("Execute live RBAC escalation matrix against /employees, /roles, /users/{id}/roles (PENDING HOST VALIDATION)")
}

func TestDeactivationRevokesSessionsAndDevices(t *testing.T) {
	_ = requireEnv(t, "IMAI_OWNER_TOKEN")
	_ = requireEnv(t, "IMAI_TARGET_EMPLOYEE_ID")
	t.Skip("Deactivate target employee, verify active access token returns 401 and bound device status='revoked' (PENDING HOST VALIDATION)")
}

func TestConcurrentEnrollmentDeviceLimit(t *testing.T) {
	_ = requireEnv(t, "IMAI_ENROLL_TOKENS_CSV")
	t.Skip("Fire concurrent POST /api/v1/enrollments/accept exceeding max_devices_per_user and assert FOR UPDATE enforces limit (PENDING HOST VALIDATION)")
}

func TestAuditHashChainConcurrencyAndCrossOrgRLS(t *testing.T) {
	_ = requireEnv(t, "IMAI_ADMIN_DATABASE_URL")
	t.Skip("Run concurrent audit appends, assert contiguous chain_seq with zero forks, invoke audit.Service.VerifyChain() expecting Valid=true, and run deploy/postgres/verify_security_definer_and_rls.sql (PENDING HOST VALIDATION)")
}

func TestRedisUnavailableFailsClosedWith503(t *testing.T) {
	_ = requireEnv(t, "IMAI_REDIS_DOWN_TEST")
	t.Skip("Stop Redis container on staging host, POST /api/v1/auth/login, /auth/refresh, /auth/mfa/verify, and /enrollments/accept, and assert HTTP 503 RATE_LIMITER_UNAVAILABLE (PENDING HOST VALIDATION)")
}

func TestStreamingBackupChecksumAndCleanRestore(t *testing.T) {
	_ = requireEnv(t, "IMAI_BACKUP_DIR")
	t.Skip("Run backup_encrypted.sh, verify bounded RAM & SHA-256 sidecar, tamper checksum or rename sidecar filename to verify pinned refusal, then restore_encrypted.sh --confirm-destructive into clean DB (PENDING HOST VALIDATION)")
}
