package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/imai-project/imai/services/api/internal/cache"
)

type stubLimiter struct {
	allowed bool
	retry   int
	err     error
	calls   int
}

func (s *stubLimiter) AllowRateLimit(_ context.Context, _ string, _ int64, _ time.Duration) (bool, int, error) {
	s.calls++
	return s.allowed, s.retry, s.err
}

func TestAuthRateLimitingFailsClosed(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	tm := NewTokenManager(priv, 15*time.Minute, kek)
	uid, oid := uuid.New(), uuid.New()
	chal, _, err := tm.IssueMFAChallenge(uid, oid, nil)
	if err != nil {
		t.Fatalf("challenge: %v", err)
	}

	cases := []struct {
		name       string
		limiter    cache.RateLimiter
		wantStatus int
		wantRetry  string
	}{
		{name: "nil limiter returns 503", limiter: nil, wantStatus: http.StatusServiceUnavailable},
		{name: "redis error returns 503", limiter: &stubLimiter{err: errors.New("redis down")}, wantStatus: http.StatusServiceUnavailable},
		{name: "redis timeout returns 503", limiter: &stubLimiter{err: context.DeadlineExceeded}, wantStatus: http.StatusServiceUnavailable},
		{name: "limit exceeded returns 429", limiter: &stubLimiter{allowed: false, retry: 42}, wantStatus: http.StatusTooManyRequests, wantRetry: "42"},
	}

	for _, tc := range cases {
		t.Run("login/"+tc.name, func(t *testing.T) {
			h := &Handler{Limiter: tc.limiter, Tokens: tm, DefaultOrgSlug: "corp"}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"alice","password":"Password12345!"}`))
			req.RemoteAddr = "198.51.100.10:12345"
			rec := httptest.NewRecorder()
			h.Login(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantRetry != "" && rec.Header().Get("Retry-After") != tc.wantRetry {
				t.Fatalf("got Retry-After=%q, want %q", rec.Header().Get("Retry-After"), tc.wantRetry)
			}
		})

		t.Run("refresh/"+tc.name, func(t *testing.T) {
			h := &Handler{Limiter: tc.limiter, Tokens: tm}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", strings.NewReader(`{"refresh_token":"tok"}`))
			rec := httptest.NewRecorder()
			h.Refresh(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got %d, want %d", rec.Code, tc.wantStatus)
			}
		})

		t.Run("mfa_verify/"+tc.name, func(t *testing.T) {
			h := &Handler{Limiter: tc.limiter, Tokens: tm}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/verify", strings.NewReader(`{"mfa_challenge_token":"`+chal+`","code":"123456"}`))
			rec := httptest.NewRecorder()
			h.VerifyMFA(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})

		t.Run("mfa_confirm/"+tc.name, func(t *testing.T) {
			h := &Handler{Limiter: tc.limiter, Tokens: tm}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/enroll/confirm", strings.NewReader(`{"code":"123456"}`))
			req = req.WithContext(context.WithValue(req.Context(), principalKey{}, &Principal{UserID: uid, OrgID: oid}))
			rec := httptest.NewRecorder()
			h.ConfirmMFAEnrollment(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got %d, want %d", rec.Code, tc.wantStatus)
			}
		})

		t.Run("password_change/"+tc.name, func(t *testing.T) {
			h := &Handler{Limiter: tc.limiter, Tokens: tm}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/password/change", strings.NewReader(`{"current_password":"a","new_password":"NewStrongPassword123!"}`))
			req = req.WithContext(context.WithValue(req.Context(), principalKey{}, &Principal{UserID: uid, OrgID: oid}))
			rec := httptest.NewRecorder()
			h.ChangePassword(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got %d, want %d", rec.Code, tc.wantStatus)
			}
		})
	}

	// Verify allowed request passes the rate limiter gate cleanly (not 429/503) before DB layer.
	okLim := &stubLimiter{allowed: true}
	h := &Handler{Limiter: okLim, Tokens: tm, DefaultOrgSlug: "corp"}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"","password":""}`))
	rec := httptest.NewRecorder()
	h.Login(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed login payload before rate limit, got %d", rec.Code)
	}
	if !h.checkRateLimit(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil), "rl:ok", 10, time.Minute) {
		t.Fatal("expected checkRateLimit to return true when limiter allows request")
	}
	if okLim.calls != 1 {
		t.Fatalf("expected limiter called once, got %d", okLim.calls)
	}
}
