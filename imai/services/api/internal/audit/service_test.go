package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSanitizeMapRedactsRecursivelyCaseInsensitive(t *testing.T) {
	in := map[string]any{
		"safe":     "ok",
		"Password": "super-secret-value",
		"nested": map[string]any{
			"Authorization": "Bearer abc",
			"keep":          123,
			"list": []any{
				map[string]any{
					"REFRESH_TOKEN": "rt-secret",
					"totp_secret":   "JBSWY3DP",
					"label":         "visible",
				},
			},
		},
	}
	got := sanitizeMap(in)
	if got["safe"] != "ok" {
		t.Fatalf("expected safe key intact, got %v", got["safe"])
	}
	if got["Password"] != "[REDACTED]" {
		t.Fatalf("expected Password redacted, got %v", got["Password"])
	}
	nested := got["nested"].(map[string]any)
	if nested["Authorization"] != "[REDACTED]" || nested["keep"] != 123 {
		t.Fatalf("unexpected nested sanitization: %+v", nested)
	}
	list := nested["list"].([]any)
	elem := list[0].(map[string]any)
	if elem["REFRESH_TOKEN"] != "[REDACTED]" || elem["totp_secret"] != "[REDACTED]" || elem["label"] != "visible" {
		t.Fatalf("unexpected list element sanitization: %+v", elem)
	}
}

func makeValidV2Chain(t *testing.T, orgID uuid.UUID, n int) []ChainRecord {
	t.Helper()
	actor := uuid.New()
	res := uuid.New()
	baseTime := time.Date(2026, 12, 18, 12, 0, 0, 123456000, time.UTC)

	out := make([]ChainRecord, 0, n)
	var prevHash []byte
	for i := 1; i <= n; i++ {
		seq := int64(i)
		id := uuid.New()
		meta := []byte(`{"role":"manager","step":` + string(rune('0'+i)) + `}`)
		ts := baseTime.Add(time.Duration(i) * time.Second)
		hash, err := ComputeEntryHash(ChainHashInput{
			PrevHash:       prevHash,
			OrganizationID: orgID,
			ChainSeq:       seq,
			ID:             id,
			ActorUserID:    &actor,
			Action:         "role.updated",
			ResourceType:   "user",
			ResourceID:     &res,
			Outcome:        "success",
			SourceIP:       "198.51.100.10",
			MetadataJSON:   meta,
			OccurredAt:     ts,
		})
		if err != nil {
			t.Fatalf("compute hash %d: %v", i, err)
		}
		out = append(out, ChainRecord{
			ID:             id,
			OrganizationID: orgID,
			ChainSeq:       &seq,
			HashVersion:    HashVersionV2,
			ActorUserID:    &actor,
			Action:         "role.updated",
			ResourceType:   "user",
			ResourceID:     &res,
			Outcome:        "success",
			SourceIP:       "198.51.100.10",
			MetadataJSON:   meta,
			PrevHash:       append([]byte(nil), prevHash...),
			EntryHash:      hash,
			OccurredAt:     ts,
		})
		prevHash = hash
	}
	return out
}

func TestComputeEntryHashCanonicalizationAndMicrosecondRounding(t *testing.T) {
	orgID, id, actor, res := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	tsWithNanos := time.Date(2026, 12, 18, 12, 0, 0, 123456789, time.UTC)
	tsMicros := tsWithNanos.Truncate(time.Microsecond)

	h1, err := ComputeEntryHash(ChainHashInput{
		OrganizationID: orgID, ChainSeq: 1, ID: id, ActorUserID: &actor,
		Action: "a|b", ResourceType: "user", ResourceID: &res, Outcome: "success",
		SourceIP: "::ffff:198.51.100.1", MetadataJSON: []byte(`{"b":2,"a":1}`), OccurredAt: tsWithNanos,
	})
	if err != nil {
		t.Fatalf("h1 error: %v", err)
	}
	// Key order reversed, whitespace added, IPv4-mapped IPv6 normalized, nanoseconds truncated
	h2, err := ComputeEntryHash(ChainHashInput{
		OrganizationID: orgID, ChainSeq: 1, ID: id, ActorUserID: &actor,
		Action: "a|b", ResourceType: "user", ResourceID: &res, Outcome: "success",
		SourceIP: "198.51.100.1", MetadataJSON: []byte(`{ "a" : 1 , "b" : 2 }`), OccurredAt: tsMicros,
	})
	if err != nil {
		t.Fatalf("h2 error: %v", err)
	}
	if !bytes.Equal(h1, h2) {
		t.Fatal("expected identical canonical v2 hash across JSONB reordering, IP unmap, and microsecond truncation")
	}
}

func TestVerifyEntriesDetectsAllTamperingScenarios(t *testing.T) {
	orgID := uuid.New()

	t.Run("valid chain", func(t *testing.T) {
		chain := makeValidV2Chain(t, orgID, 3)
		rep := VerifyEntries(chain)
		if !rep.Valid || rep.VerifiedV2Count != 3 || rep.HasLegacyRows {
			t.Fatalf("expected valid v2 chain of 3, got %+v", rep)
		}
	})

	t.Run("modified actor_user_id", func(t *testing.T) {
		chain := makeValidV2Chain(t, orgID, 3)
		other := uuid.New()
		chain[1].ActorUserID = &other
		rep := VerifyEntries(chain)
		if rep.Valid || rep.FailureReason != "entry_hash_mismatch" {
			t.Fatalf("expected entry_hash_mismatch on modified actor_user_id, got %+v", rep)
		}
	})

	t.Run("modified source_ip", func(t *testing.T) {
		chain := makeValidV2Chain(t, orgID, 3)
		chain[1].SourceIP = "203.0.113.99"
		rep := VerifyEntries(chain)
		if rep.Valid || rep.FailureReason != "entry_hash_mismatch" {
			t.Fatalf("expected entry_hash_mismatch on modified source_ip, got %+v", rep)
		}
	})

	t.Run("modified metadata", func(t *testing.T) {
		chain := makeValidV2Chain(t, orgID, 3)
		chain[2].MetadataJSON = []byte(`{"role":"owner","step":3}`)
		rep := VerifyEntries(chain)
		if rep.Valid || rep.FailureReason != "entry_hash_mismatch" {
			t.Fatalf("expected entry_hash_mismatch on modified metadata, got %+v", rep)
		}
	})

	t.Run("modified timestamp", func(t *testing.T) {
		chain := makeValidV2Chain(t, orgID, 3)
		chain[0].OccurredAt = chain[0].OccurredAt.Add(time.Millisecond)
		rep := VerifyEntries(chain)
		if rep.Valid || rep.FailureReason != "entry_hash_mismatch" {
			t.Fatalf("expected entry_hash_mismatch on modified timestamp, got %+v", rep)
		}
	})

	t.Run("modified previous hash", func(t *testing.T) {
		chain := makeValidV2Chain(t, orgID, 3)
		chain[2].PrevHash[0] ^= 0xff
		rep := VerifyEntries(chain)
		if rep.Valid || rep.FailureReason != "prev_hash_mismatch" {
			t.Fatalf("expected prev_hash_mismatch, got %+v", rep)
		}
	})

	t.Run("deleted entry", func(t *testing.T) {
		chain := makeValidV2Chain(t, orgID, 3)
		deleted := []ChainRecord{chain[0], chain[2]}
		rep := VerifyEntries(deleted)
		if rep.Valid || rep.FailureReason != "sequence_gap_or_deleted_entry" {
			t.Fatalf("expected sequence_gap_or_deleted_entry, got %+v", rep)
		}
	})

	t.Run("reordered entries", func(t *testing.T) {
		chain := makeValidV2Chain(t, orgID, 3)
		reordered := []ChainRecord{chain[0], chain[2], chain[1]}
		rep := VerifyEntries(reordered)
		if rep.Valid || rep.FailureReason != "sequence_gap_or_deleted_entry" {
			t.Fatalf("expected sequence failure on reordered entries, got %+v", rep)
		}
		reorderedHead := []ChainRecord{chain[1], chain[0], chain[2]}
		rep2 := VerifyEntries(reorderedHead)
		if rep2.Valid || rep2.FailureReason != "genesis_sequence_not_one" {
			t.Fatalf("expected genesis_sequence_not_one on swapped head, got %+v", rep2)
		}
	})
}

func TestVerifyEntriesLegacyV1AndNullSeqReportedSeparately(t *testing.T) {
	orgID, resID := uuid.New(), uuid.New()
	ts := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	meta := []byte(`{"legacy":true}`)
	seq1 := int64(1)
	v1Hash := ComputeLegacyV1EntryHash(nil, orgID, seq1, "auth.login", "user", &resID, "success", meta, ts)

	nullRow := ChainRecord{ID: uuid.New(), OrganizationID: orgID, ChainSeq: nil, HashVersion: HashVersionLegacyV1, Action: "legacy.prechain"}
	v1Row := ChainRecord{
		ID: uuid.New(), OrganizationID: orgID, ChainSeq: &seq1, HashVersion: HashVersionLegacyV1,
		Action: "auth.login", ResourceType: "user", ResourceID: &resID, Outcome: "success",
		MetadataJSON: meta, PrevHash: nil, EntryHash: v1Hash, OccurredAt: ts,
	}

	rep := VerifyEntries([]ChainRecord{nullRow, v1Row})
	if !rep.Valid || !rep.HasLegacyRows || rep.LegacyNullSeqCount != 1 || rep.VerifiedLegacyV1Count != 1 || rep.VerifiedV2Count != 0 {
		t.Fatalf("expected legacy rows counted separately and never claimed as v2, got %+v", rep)
	}
}

func TestSignedCheckpointRoundTripAndTamperDetection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	orgID := uuid.New()
	hash := bytes.Repeat([]byte{0xab}, 32)
	cp, err := SignCheckpoint(priv, orgID, 42, hash, time.Now())
	if err != nil {
		t.Fatalf("sign checkpoint: %v", err)
	}
	if !VerifyCheckpoint(pub, cp) {
		t.Fatal("expected valid Ed25519 checkpoint signature")
	}
	cp.ChainSeq = 43
	if VerifyCheckpoint(pub, cp) {
		t.Fatal("expected tampered checkpoint chain_seq to fail verification")
	}
}
