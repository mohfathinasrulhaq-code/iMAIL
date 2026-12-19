package serverid

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestSignAndVerifyDescriptor(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	id := NewIdentity(priv)
	srvID := uuid.New()
	orgID := uuid.New()

	desc := id.SignDescriptor(srvID, orgID, "Acme Corp", "1.0.0-phase1", "https://imai.corp.local", "https://imai.example.com", []string{"pairing"})
	if !VerifyDescriptor(desc, id.Fingerprint()) {
		t.Fatal("expected valid descriptor signature to verify")
	}

	// Wrong pinned fingerprint MUST fail
	if VerifyDescriptor(desc, strings.Repeat("0", 64)) {
		t.Fatal("expected mismatched fingerprint to fail verification")
	}

	// Tampered URL MUST fail
	tampered := desc
	tampered.RemoteBaseURL = "https://evil.example.com"
	if VerifyDescriptor(tampered, id.Fingerprint()) {
		t.Fatal("expected tampered remote URL to fail verification")
	}

	qr := id.BuildPairingQR(srvID, orgID, desc.LANBaseURL, desc.RemoteBaseURL, "onetime_tok_123")
	if !strings.HasPrefix(qr, "imai://pair?") || !strings.Contains(qr, "fp="+id.Fingerprint()) {
		t.Fatalf("unexpected QR URI: %s", qr)
	}
	if strings.Contains(strings.ToLower(qr), "password") {
		t.Fatalf("QR URI must never contain permanent password credentials: %s", qr)
	}
}
