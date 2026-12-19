package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

type AccessClaims struct {
	OrgID       string   `json:"org_id"`
	SessionID   string   `json:"sid"`
	DeviceID    string   `json:"did,omitempty"`
	MFAVerified bool     `json:"mfa"`
	Roles       []string `json:"roles,omitempty"`
	Purpose     string   `json:"pur,omitempty"` // empty = access token, "mfa_challenge" = challenge only
	jwt.RegisteredClaims
}

type TokenManager struct {
	priv      ed25519.PrivateKey
	pub       ed25519.PublicKey
	accessTTL time.Duration
	masterKEK []byte
}

func NewTokenManager(priv ed25519.PrivateKey, accessTTL time.Duration, masterKEK []byte) *TokenManager {
	return &TokenManager{
		priv:      priv,
		pub:       priv.Public().(ed25519.PublicKey),
		accessTTL: accessTTL,
		masterKEK: masterKEK,
	}
}

func (tm *TokenManager) IssueAccessToken(userID, orgID, sessionID uuid.UUID, deviceID *uuid.UUID, mfa bool, roles []string) (string, error) {
	now := time.Now().UTC()
	did := ""
	if deviceID != nil {
		did = deviceID.String()
	}
	claims := AccessClaims{
		OrgID:       orgID.String(),
		SessionID:   sessionID.String(),
		DeviceID:    did,
		MFAVerified: mfa,
		Roles:       roles,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(tm.accessTTL)),
			ID:        uuid.NewString(),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(tm.priv)
}

// IssueMFAChallenge returns (signedChallengeJWT, jti, error) so the JTI can be stored
// as a single-use token inside Redis (Finding #4).
func (tm *TokenManager) IssueMFAChallenge(userID, orgID uuid.UUID, deviceID *uuid.UUID) (string, string, error) {
	now := time.Now().UTC()
	did := ""
	if deviceID != nil {
		did = deviceID.String()
	}
	jti := uuid.NewString()
	claims := AccessClaims{
		OrgID:    orgID.String(),
		DeviceID: did,
		Purpose:  "mfa_challenge",
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   userID.String(),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
			ID:        jti,
		},
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(tm.priv)
	return signed, jti, err
}

func (tm *TokenManager) Parse(tokenStr string) (*AccessClaims, error) {
	tok, err := jwt.ParseWithClaims(tokenStr, &AccessClaims{}, func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodEdDSA {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return tm.pub, nil
	})
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(*AccessClaims)
	if !ok || !tok.Valid {
		return nil, errors.New("invalid token claims")
	}
	return claims, nil
}

func GenerateOpaqueToken() (string, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	plain := base64.RawURLEncoding.EncodeToString(raw)
	return plain, HashToken(plain), nil
}

func HashToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

func (tm *TokenManager) EncryptSecret(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(tm.masterKEK)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func (tm *TokenManager) DecryptSecret(sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(tm.masterKEK)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, nil)
}
