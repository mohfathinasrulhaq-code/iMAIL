package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestTokenManagerAndSecretSealing(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	kek := make([]byte, 32)
	_, _ = rand.Read(kek)
	tm := NewTokenManager(priv, 15*time.Minute, kek)

	uid, oid, sid, did := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	tok, err := tm.IssueAccessToken(uid, oid, sid, &did, true, []string{"owner"})
	if err != nil {
		t.Fatalf("issue token: %v", err)
	}
	claims, err := tm.Parse(tok)
	if err != nil {
		t.Fatalf("parse token: %v", err)
	}
	if claims.Subject != uid.String() || claims.OrgID != oid.String() || !claims.MFAVerified {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Challenge token MUST carry purpose=mfa_challenge and a unique single-use JTI
	ch, jti, err := tm.IssueMFAChallenge(uid, oid, &did)
	if err != nil {
		t.Fatalf("issue challenge: %v", err)
	}
	if jti == "" {
		t.Fatal("expected non-empty single-use JTI for MFA challenge")
	}
	chClaims, err := tm.Parse(ch)
	if err != nil || chClaims.Purpose != "mfa_challenge" || chClaims.ID != jti {
		t.Fatalf("expected mfa_challenge purpose and matching jti, got %+v err=%v", chClaims, err)
	}

	// AES-256-GCM secret sealing round-trip + tamper check
	plain := []byte("JBSWY3DPEHPK3PXP")
	sealed, err := tm.EncryptSecret(plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	got, err := tm.DecryptSecret(sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("unseal mismatch: err=%v", err)
	}
	sealed[len(sealed)-1] ^= 0xff
	if _, err := tm.DecryptSecret(sealed); err == nil {
		t.Fatal("expected tampered ciphertext to fail authentication")
	}

	// Opaque tokens must be unique and hash deterministically
	p1, h1, _ := GenerateOpaqueToken()
	p2, h2, _ := GenerateOpaqueToken()
	if p1 == p2 || h1 == h2 || HashToken(p1) != h1 {
		t.Fatal("opaque token generation/hashing invariant failed")
	}
}
