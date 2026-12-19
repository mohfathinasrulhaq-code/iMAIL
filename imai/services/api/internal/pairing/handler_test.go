package pairing

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type stubLimiter struct {
	allowed bool
	retry   int
	err     error
}

func (s *stubLimiter) AllowRateLimit(_ context.Context, _ string, _ int64, _ time.Duration) (bool, int, error) {
	return s.allowed, s.retry, s.err
}

func TestAcceptEnrollmentRateLimiterFailsClosed(t *testing.T) {
	payload := `{"token":"tok","platform":"android","device_public_key_b64":"AAAA","mls_signature_key_b64":"AAAA"}`

	cases := []struct {
		name       string
		limiter    *stubLimiter
		nilLimiter bool
		wantStatus int
	}{
		{name: "nil limiter returns 503", nilLimiter: true, wantStatus: http.StatusServiceUnavailable},
		{name: "redis unavailable returns 503", limiter: &stubLimiter{err: errors.New("conn refused")}, wantStatus: http.StatusServiceUnavailable},
		{name: "redis timeout returns 503", limiter: &stubLimiter{err: context.DeadlineExceeded}, wantStatus: http.StatusServiceUnavailable},
		{name: "limit exceeded returns 429", limiter: &stubLimiter{allowed: false, retry: 15}, wantStatus: http.StatusTooManyRequests},
		{name: "allowed proceeds to payload validation", limiter: &stubLimiter{allowed: true}, wantStatus: http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handler{}
			if !tc.nilLimiter {
				h.Limiter = tc.limiter
			}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/enrollments/accept", strings.NewReader(payload))
			rec := httptest.NewRecorder()
			h.AcceptEnrollment(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}
