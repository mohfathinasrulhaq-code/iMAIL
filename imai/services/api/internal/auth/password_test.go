package auth

import (
	"context"
	"strings"
	"testing"
)

func TestArgon2idHashAndVerify(t *testing.T) {
	h := NewPasswordHasher(2)
	ctx := context.Background()

	if _, err := h.Hash(ctx, "short"); err == nil {
		t.Fatal("expected weak password <10 chars to be rejected")
	}

	encoded, err := h.Hash(ctx, "CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("hash failed: %v", err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$") {
		t.Fatalf("expected argon2id PHC format, got %s", encoded)
	}

	ok, err := h.Verify(ctx, "CorrectHorseBatteryStaple!", encoded)
	if err != nil || !ok {
		t.Fatalf("expected password verification to succeed, err=%v", err)
	}

	wrong, err := h.Verify(ctx, "WrongPassword123!", encoded)
	if err != nil || wrong {
		t.Fatalf("expected wrong password to fail verification, ok=%v err=%v", wrong, err)
	}
}
