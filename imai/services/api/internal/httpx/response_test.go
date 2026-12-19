package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeJSONRejectsUnknownFieldsAndTrailingContent(t *testing.T) {
	type sample struct {
		Name string `json:"name"`
	}

	var dst sample
	rOK := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"imai"}`))
	if err := DecodeJSON(rOK, &dst); err != nil || dst.Name != "imai" {
		t.Fatalf("expected valid JSON to decode, got name=%q err=%v", dst.Name, err)
	}

	rTrail := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"imai"}{"extra":1}`))
	if err := DecodeJSON(rTrail, &dst); err == nil {
		t.Fatal("expected trailing JSON content to be rejected")
	}

	rUnknown := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"imai","admin":true}`))
	if err := DecodeJSON(rUnknown, &dst); err == nil {
		t.Fatal("expected unknown JSON field to be rejected")
	}
}

func TestClientIPTrustsOnlyPrivateOrLoopbackProxy(t *testing.T) {
	rPublic := httptest.NewRequest(http.MethodGet, "/", nil)
	rPublic.RemoteAddr = "203.0.113.10:44321"
	rPublic.Header.Set("X-Real-IP", "10.0.0.1")
	if got := ClientIP(rPublic); got != "203.0.113.10" {
		t.Fatalf("must ignore X-Real-IP from public peer, got %q", got)
	}

	rProxy := httptest.NewRequest(http.MethodGet, "/", nil)
	rProxy.RemoteAddr = "172.18.0.2:55123"
	rProxy.Header.Set("X-Real-IP", "198.51.100.42")
	if got := ClientIP(rProxy); got != "198.51.100.42" {
		t.Fatalf("expected X-Real-IP from private Docker bridge proxy, got %q", got)
	}

	rMapped := httptest.NewRequest(http.MethodGet, "/", nil)
	rMapped.RemoteAddr = "[::ffff:172.18.0.2]:55123"
	rMapped.Header.Set("X-Real-IP", "198.51.100.43")
	if got := ClientIP(rMapped); got != "198.51.100.43" {
		t.Fatalf("expected X-Real-IP from IPv4-mapped IPv6 private proxy, got %q", got)
	}

	rBadHeader := httptest.NewRequest(http.MethodGet, "/", nil)
	rBadHeader.RemoteAddr = "127.0.0.1:12345"
	rBadHeader.Header.Set("X-Real-IP", "not-an-ip")
	if got := ClientIP(rBadHeader); got != "127.0.0.1" {
		t.Fatalf("must fall back to peer IP on malformed X-Real-IP, got %q", got)
	}
}
