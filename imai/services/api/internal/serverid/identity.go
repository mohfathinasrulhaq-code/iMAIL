package serverid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"

	"github.com/google/uuid"
)

// Descriptor is the signed application-layer server identity manifest (ADR-005).
// Clients verify the signature against the Ed25519 fingerprint pinned via QR pairing.
type Descriptor struct {
	ServerID          uuid.UUID `json:"server_id"`
	OrgID             uuid.UUID `json:"org_id"`
	OrgName           string    `json:"org_name"`
	Version           string    `json:"version"`
	APIVersion        string    `json:"api_version"`
	LANBaseURL        string    `json:"lan_base_url,omitempty"`
	RemoteBaseURL     string    `json:"remote_base_url,omitempty"`
	Ed25519PubKeyB64  string    `json:"ed25519_pubkey_b64"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	SignatureB64      string    `json:"signature_b64"`
	Capabilities      []string  `json:"capabilities,omitempty"`
}

type Identity struct {
	priv        ed25519.PrivateKey
	pub         ed25519.PublicKey
	fingerprint string
}

func NewIdentity(priv ed25519.PrivateKey) *Identity {
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	return &Identity{
		priv:        priv,
		pub:         pub,
		fingerprint: hex.EncodeToString(sum[:]),
	}
}

func (i *Identity) PublicKeyBytes() []byte {
	return append([]byte(nil), i.pub...)
}

func (i *Identity) PublicKeyB64() string {
	return base64.StdEncoding.EncodeToString(i.pub)
}

func (i *Identity) Fingerprint() string {
	return i.fingerprint
}

// SignDescriptor builds a canonically serialized descriptor signed with the server Ed25519 key.
func (i *Identity) SignDescriptor(serverID, orgID uuid.UUID, orgName, version, lanURL, remoteURL string, caps []string) Descriptor {
	d := Descriptor{
		ServerID:          serverID,
		OrgID:             orgID,
		OrgName:           orgName,
		Version:           version,
		APIVersion:        "v1",
		LANBaseURL:        lanURL,
		RemoteBaseURL:     remoteURL,
		Ed25519PubKeyB64:  i.PublicKeyB64(),
		FingerprintSHA256: i.fingerprint,
		Capabilities:      caps,
	}
	canonical := canonicalBytes(d)
	sig := ed25519.Sign(i.priv, canonical)
	d.SignatureB64 = base64.StdEncoding.EncodeToString(sig)
	return d
}

// VerifyDescriptor verifies both fingerprint match and Ed25519 signature integrity.
func VerifyDescriptor(d Descriptor, expectedFingerprint string) bool {
	pub, err := base64.StdEncoding.DecodeString(d.Ed25519PubKeyB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	sum := sha256.Sum256(pub)
	fp := hex.EncodeToString(sum[:])
	if fp != d.FingerprintSHA256 || (expectedFingerprint != "" && fp != expectedFingerprint) {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(d.SignatureB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), canonicalBytes(d), sig)
}

// BuildPairingQR generates an `imai://pair` URI with zero permanent credentials.
func (i *Identity) BuildPairingQR(serverID, orgID uuid.UUID, lanURL, remoteURL, enrollmentToken string) string {
	q := url.Values{}
	q.Set("v", "1")
	q.Set("server_id", serverID.String())
	q.Set("org_id", orgID.String())
	q.Set("fp", i.fingerprint)
	q.Set("token", enrollmentToken)
	if lanURL != "" {
		q.Set("lan", lanURL)
	}
	if remoteURL != "" {
		q.Set("remote", remoteURL)
	}
	return "imai://pair?" + q.Encode()
}

func canonicalBytes(d Descriptor) []byte {
	payload := struct {
		ServerID          string `json:"server_id"`
		OrgID             string `json:"org_id"`
		Version           string `json:"version"`
		APIVersion        string `json:"api_version"`
		LANBaseURL        string `json:"lan_base_url"`
		RemoteBaseURL     string `json:"remote_base_url"`
		FingerprintSHA256 string `json:"fingerprint_sha256"`
	}{
		ServerID:          d.ServerID.String(),
		OrgID:             d.OrgID.String(),
		Version:           d.Version,
		APIVersion:        d.APIVersion,
		LANBaseURL:        d.LANBaseURL,
		RemoteBaseURL:     d.RemoteBaseURL,
		FingerprintSHA256: d.FingerprintSHA256,
	}
	b, _ := json.Marshal(payload)
	return b
}
