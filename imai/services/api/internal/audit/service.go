package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/imai-project/imai/services/api/internal/database"
)

const (
	HashVersionLegacyV1 int16  = 1
	HashVersionV2       int16  = 2
	HashFormatV2        string = "imai-audit-v2"
	CheckpointFormatV1  string = "imai-audit-checkpoint-v1"
)

type Entry struct {
	OrganizationID uuid.UUID
	ActorUserID    *uuid.UUID
	Action         string
	ResourceType   string
	ResourceID     *uuid.UUID
	Outcome        string // success | denied | failure
	SourceIP       string
	Metadata       map[string]any
}

type LogRecord struct {
	ID           uuid.UUID      `json:"id"`
	ChainSeq     *int64         `json:"chain_seq,omitempty"`
	HashVersion  int16          `json:"hash_version"`
	ActorUserID  *uuid.UUID     `json:"actor_user_id,omitempty"`
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type"`
	ResourceID   *uuid.UUID     `json:"resource_id,omitempty"`
	Outcome      string         `json:"outcome"`
	SourceIP     *string        `json:"source_ip,omitempty"`
	Metadata     map[string]any `json:"metadata"`
	EntryHashHex string         `json:"entry_hash,omitempty"`
	OccurredAt   time.Time      `json:"occurred_at"`
}

// ChainRecord holds full raw database fields required for cryptographic chain verification.
type ChainRecord struct {
	ID             uuid.UUID
	OrganizationID uuid.UUID
	ChainSeq       *int64
	HashVersion    int16
	ActorUserID    *uuid.UUID
	Action         string
	ResourceType   string
	ResourceID     *uuid.UUID
	Outcome        string
	SourceIP       string
	MetadataJSON   []byte
	PrevHash       []byte
	EntryHash      []byte
	OccurredAt     time.Time
}

// ChainHashInput defines every field bound by canonical hash format `imai-audit-v2`.
type ChainHashInput struct {
	PrevHash       []byte
	OrganizationID uuid.UUID
	ChainSeq       int64
	ID             uuid.UUID
	ActorUserID    *uuid.UUID
	Action         string
	ResourceType   string
	ResourceID     *uuid.UUID
	Outcome        string
	SourceIP       string
	MetadataJSON   []byte
	OccurredAt     time.Time
}

type VerificationReport struct {
	Valid                 bool   `json:"valid"`
	TotalRecords          int    `json:"total_records"`
	VerifiedV2Count       int    `json:"verified_v2_count"`
	VerifiedLegacyV1Count int    `json:"verified_legacy_v1_count"`
	LegacyNullSeqCount    int    `json:"legacy_null_seq_count"`
	HasLegacyRows         bool   `json:"has_legacy_rows"`
	FailureReason         string `json:"failure_reason,omitempty"`
	FailedRecordID        string `json:"failed_record_id,omitempty"`
	FailedChainSeq        *int64 `json:"failed_chain_seq,omitempty"`
}

// SignedCheckpoint anchors an organization's audit chain head outside PostgreSQL.
// NOTE: A hash chain stored ONLY inside PostgreSQL is tamper-evident, NOT immutable
// against a compromised database superuser. Persist signed checkpoints in an external
// append-only / WORM sink to detect full-table rewrites.
type SignedCheckpoint struct {
	Format         string    `json:"format"`
	OrganizationID uuid.UUID `json:"organization_id"`
	ChainSeq       int64     `json:"chain_seq"`
	EntryHashHex   string    `json:"entry_hash_hex"`
	SignedAt       time.Time `json:"signed_at"`
	SignatureB64   string    `json:"signature_b64"`
}

// CheckpointSink persists signed chain-head checkpoints to external storage.
// Leave nil when no external sink is configured yet (documented in ADR-017).
type CheckpointSink interface {
	PersistCheckpoint(ctx context.Context, cp SignedCheckpoint) error
}

type Service struct {
	DB               *database.DB
	Logger           *slog.Logger
	CheckpointKey    ed25519.PrivateKey // Optional Ed25519 key for signing chain-head checkpoints.
	CheckpointSink   CheckpointSink     // Optional external store (nil => external anchoring not yet enabled).
}

var forbiddenMetaKeys = map[string]bool{
	"password": true, "password_hash": true, "token": true,
	"refresh_token": true, "access_token": true, "secret": true,
	"api_key": true, "private_key": true, "totp_secret": true,
	"plaintext": true, "authorization": true, "recovery_codes": true,
}

func sanitizeValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return sanitizeMap(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = sanitizeValue(item)
		}
		return out
	default:
		return v
	}
}

func sanitizeMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if forbiddenMetaKeys[strings.ToLower(k)] {
			out[k] = "[REDACTED]"
		} else {
			out[k] = sanitizeValue(v)
		}
	}
	return out
}

// canonicalizeJSON normalizes JSON whitespace and sorts object keys lexicographically
// via Go's encoding/json so PostgreSQL JSONB round-trips produce identical bytes.
func canonicalizeJSON(raw []byte) (json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage(`{}`), nil
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil, fmt.Errorf("canonicalize audit metadata: %w", err)
	}
	if generic == nil {
		return json.RawMessage(`{}`), nil
	}
	out, err := json.Marshal(generic)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical audit metadata: %w", err)
	}
	return json.RawMessage(out), nil
}

type canonicalV2Payload struct {
	Version        string          `json:"version"`
	PrevHashHex    string          `json:"prev_hash_hex"`
	OrganizationID string          `json:"organization_id"`
	ChainSeq       int64           `json:"chain_seq"`
	ID             string          `json:"id"`
	ActorUserID    *string         `json:"actor_user_id"`
	Action         string          `json:"action"`
	ResourceType   string          `json:"resource_type"`
	ResourceID     *string         `json:"resource_id"`
	Outcome        string          `json:"outcome"`
	SourceIP       string          `json:"source_ip"`
	Metadata       json.RawMessage `json:"metadata"`
	OccurredAt     string          `json:"occurred_at"`
}

func normalizeSourceIP(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String()
	}
	return trimmed
}

// ComputeEntryHash computes canonical v2 SHA-256 hash (`imai-audit-v2`) binding all
// identifying record fields with deterministic JSON serialization and microsecond UTC time.
func ComputeEntryHash(in ChainHashInput) ([]byte, error) {
	canonMeta, err := canonicalizeJSON(in.MetadataJSON)
	if err != nil {
		return nil, err
	}
	var actorStr *string
	if in.ActorUserID != nil {
		s := in.ActorUserID.String()
		actorStr = &s
	}
	var resStr *string
	if in.ResourceID != nil {
		s := in.ResourceID.String()
		resStr = &s
	}
	payload := canonicalV2Payload{
		Version:        HashFormatV2,
		PrevHashHex:    hex.EncodeToString(in.PrevHash),
		OrganizationID: in.OrganizationID.String(),
		ChainSeq:       in.ChainSeq,
		ID:             in.ID.String(),
		ActorUserID:    actorStr,
		Action:         in.Action,
		ResourceType:   in.ResourceType,
		ResourceID:     resStr,
		Outcome:        in.Outcome,
		SourceIP:       normalizeSourceIP(in.SourceIP),
		Metadata:       canonMeta,
		OccurredAt:     in.OccurredAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical audit payload: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return sum[:], nil
}

// ComputeLegacyV1EntryHash preserves the historical Phase 1 v1 formula strictly for
// read-only verification of existing `hash_version = 1` records. Do NOT use for new writes,
// and never report v1 rows as verified under v2.
func ComputeLegacyV1EntryHash(prevHash []byte, orgID uuid.UUID, chainSeq int64, action, resourceType string, resourceID *uuid.UUID, outcome string, metaJSON []byte, occurredAt time.Time) []byte {
	h := sha256.New()
	h.Write(prevHash)
	h.Write([]byte(fmt.Sprintf("|%s|%d|%s|%s|", orgID.String(), chainSeq, action, resourceType)))
	if resourceID != nil {
		h.Write([]byte(resourceID.String()))
	}
	h.Write([]byte(fmt.Sprintf("|%s|", outcome)))
	h.Write(metaJSON)
	h.Write([]byte("|" + occurredAt.UTC().Format(time.RFC3339Nano)))
	return h.Sum(nil)
}

// VerifyEntries verifies genesis, contiguous sequence order, prev_hash links, and
// per-record hash integrity (`v1` legacy vs `v2` canonical). Legacy NULL chain_seq
// rows are counted explicitly and never falsely reported as verified.
func VerifyEntries(entries []ChainRecord) VerificationReport {
	report := VerificationReport{Valid: true, TotalRecords: len(entries)}
	var prevSeq int64
	var prevHash []byte
	seenChained := false

	for _, rec := range entries {
		if rec.ChainSeq == nil {
			report.LegacyNullSeqCount++
			report.HasLegacyRows = true
			continue
		}
		seq := *rec.ChainSeq
		if !seenChained {
			if seq != 1 {
				return VerificationReport{
					Valid: false, TotalRecords: len(entries),
					VerifiedV2Count: report.VerifiedV2Count, VerifiedLegacyV1Count: report.VerifiedLegacyV1Count,
					LegacyNullSeqCount: report.LegacyNullSeqCount, HasLegacyRows: report.HasLegacyRows,
					FailureReason: "genesis_sequence_not_one", FailedRecordID: rec.ID.String(), FailedChainSeq: rec.ChainSeq,
				}
			}
			if len(rec.PrevHash) != 0 {
				return VerificationReport{
					Valid: false, TotalRecords: len(entries),
					VerifiedV2Count: report.VerifiedV2Count, VerifiedLegacyV1Count: report.VerifiedLegacyV1Count,
					LegacyNullSeqCount: report.LegacyNullSeqCount, HasLegacyRows: report.HasLegacyRows,
					FailureReason: "genesis_prev_hash_not_empty", FailedRecordID: rec.ID.String(), FailedChainSeq: rec.ChainSeq,
				}
			}
		} else {
			if seq != prevSeq+1 {
				reason := "sequence_gap_or_deleted_entry"
				if seq <= prevSeq {
					reason = "sequence_reordered_or_duplicate"
				}
				return VerificationReport{
					Valid: false, TotalRecords: len(entries),
					VerifiedV2Count: report.VerifiedV2Count, VerifiedLegacyV1Count: report.VerifiedLegacyV1Count,
					LegacyNullSeqCount: report.LegacyNullSeqCount, HasLegacyRows: report.HasLegacyRows,
					FailureReason: reason, FailedRecordID: rec.ID.String(), FailedChainSeq: rec.ChainSeq,
				}
			}
			if !bytes.Equal(rec.PrevHash, prevHash) {
				return VerificationReport{
					Valid: false, TotalRecords: len(entries),
					VerifiedV2Count: report.VerifiedV2Count, VerifiedLegacyV1Count: report.VerifiedLegacyV1Count,
					LegacyNullSeqCount: report.LegacyNullSeqCount, HasLegacyRows: report.HasLegacyRows,
					FailureReason: "prev_hash_mismatch", FailedRecordID: rec.ID.String(), FailedChainSeq: rec.ChainSeq,
				}
			}
		}

		var wantHash []byte
		switch rec.HashVersion {
		case HashVersionV2:
			h, err := ComputeEntryHash(ChainHashInput{
				PrevHash:       rec.PrevHash,
				OrganizationID: rec.OrganizationID,
				ChainSeq:       seq,
				ID:             rec.ID,
				ActorUserID:    rec.ActorUserID,
				Action:         rec.Action,
				ResourceType:   rec.ResourceType,
				ResourceID:     rec.ResourceID,
				Outcome:        rec.Outcome,
				SourceIP:       rec.SourceIP,
				MetadataJSON:   rec.MetadataJSON,
				OccurredAt:     rec.OccurredAt,
			})
			if err != nil {
				return VerificationReport{
					Valid: false, TotalRecords: len(entries),
					VerifiedV2Count: report.VerifiedV2Count, VerifiedLegacyV1Count: report.VerifiedLegacyV1Count,
					LegacyNullSeqCount: report.LegacyNullSeqCount, HasLegacyRows: report.HasLegacyRows,
					FailureReason: "hash_compute_error", FailedRecordID: rec.ID.String(), FailedChainSeq: rec.ChainSeq,
				}
			}
			wantHash = h
			report.VerifiedV2Count++
		case HashVersionLegacyV1:
			wantHash = ComputeLegacyV1EntryHash(
				rec.PrevHash, rec.OrganizationID, seq, rec.Action, rec.ResourceType,
				rec.ResourceID, rec.Outcome, rec.MetadataJSON, rec.OccurredAt,
			)
			report.VerifiedLegacyV1Count++
			report.HasLegacyRows = true
		default:
			return VerificationReport{
				Valid: false, TotalRecords: len(entries),
				VerifiedV2Count: report.VerifiedV2Count, VerifiedLegacyV1Count: report.VerifiedLegacyV1Count,
				LegacyNullSeqCount: report.LegacyNullSeqCount, HasLegacyRows: report.HasLegacyRows,
				FailureReason: "unsupported_hash_version", FailedRecordID: rec.ID.String(), FailedChainSeq: rec.ChainSeq,
			}
		}

		if !bytes.Equal(rec.EntryHash, wantHash) {
			return VerificationReport{
				Valid: false, TotalRecords: len(entries),
				VerifiedV2Count: report.VerifiedV2Count, VerifiedLegacyV1Count: report.VerifiedLegacyV1Count,
				LegacyNullSeqCount: report.LegacyNullSeqCount, HasLegacyRows: report.HasLegacyRows,
				FailureReason: "entry_hash_mismatch", FailedRecordID: rec.ID.String(), FailedChainSeq: rec.ChainSeq,
			}
		}

		seenChained = true
		prevSeq = seq
		prevHash = rec.EntryHash
	}
	return report
}

func checkpointCanonicalBytes(cp SignedCheckpoint) ([]byte, error) {
	return json.Marshal(struct {
		Format         string `json:"format"`
		OrganizationID string `json:"organization_id"`
		ChainSeq       int64  `json:"chain_seq"`
		EntryHashHex   string `json:"entry_hash_hex"`
		SignedAt       string `json:"signed_at"`
	}{
		Format:         cp.Format,
		OrganizationID: cp.OrganizationID.String(),
		ChainSeq:       cp.ChainSeq,
		EntryHashHex:   cp.EntryHashHex,
		SignedAt:       cp.SignedAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
	})
}

// SignCheckpoint creates an Ed25519-signed chain-head checkpoint suitable for external storage.
func SignCheckpoint(priv ed25519.PrivateKey, orgID uuid.UUID, chainSeq int64, entryHash []byte, signedAt time.Time) (SignedCheckpoint, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedCheckpoint{}, errors.New("invalid ed25519 private key")
	}
	cp := SignedCheckpoint{
		Format:         CheckpointFormatV1,
		OrganizationID: orgID,
		ChainSeq:       chainSeq,
		EntryHashHex:   hex.EncodeToString(entryHash),
		SignedAt:       signedAt.UTC().Truncate(time.Microsecond),
	}
	msg, err := checkpointCanonicalBytes(cp)
	if err != nil {
		return SignedCheckpoint{}, err
	}
	sig := ed25519.Sign(priv, msg)
	cp.SignatureB64 = base64.StdEncoding.EncodeToString(sig)
	return cp, nil
}

// VerifyCheckpoint validates an Ed25519-signed audit checkpoint against a trusted public key.
func VerifyCheckpoint(pub ed25519.PublicKey, cp SignedCheckpoint) bool {
	if len(pub) != ed25519.PublicKeySize || cp.Format != CheckpointFormatV1 {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(cp.SignatureB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	msg, err := checkpointCanonicalBytes(cp)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}

// Record appends a strictly linearized, canonical v2 tamper-evident audit entry.
// Acquires a per-organization transaction-level advisory lock so concurrent writes
// never fork `chain_seq` or `prev_hash`.
func (s *Service) Record(ctx context.Context, e Entry) error {
	if e.OrganizationID == uuid.Nil || e.Action == "" || e.ResourceType == "" {
		return errors.New("audit entry missing required fields")
	}
	metaBytes, err := json.Marshal(sanitizeMap(e.Metadata))
	if err != nil {
		return fmt.Errorf("marshal audit metadata: %w", err)
	}
	var ipVal any
	canonicalIP := ""
	if addr, err := netip.ParseAddr(strings.TrimSpace(e.SourceIP)); err == nil {
		canonicalIP = addr.Unmap().String()
		ipVal = canonicalIP
	}

	var nextSeq int64
	var entryHash []byte
	now := time.Now().UTC().Truncate(time.Microsecond)
	entryID := uuid.New()

	err = s.DB.WithOrgTx(ctx, e.OrganizationID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 7771))`, e.OrganizationID.String()); err != nil {
			return fmt.Errorf("acquire audit lock: %w", err)
		}

		var prevSeq int64
		var prevHash []byte
		err := tx.QueryRow(ctx, `
			SELECT COALESCE(chain_seq, 0), entry_hash
			FROM public.audit_logs
			WHERE organization_id = $1 AND chain_seq IS NOT NULL
			ORDER BY chain_seq DESC
			LIMIT 1
		`, e.OrganizationID).Scan(&prevSeq, &prevHash)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read previous audit chain head: %w", err)
		}

		nextSeq = prevSeq + 1
		entryHash, err = ComputeEntryHash(ChainHashInput{
			PrevHash:       prevHash,
			OrganizationID: e.OrganizationID,
			ChainSeq:       nextSeq,
			ID:             entryID,
			ActorUserID:    e.ActorUserID,
			Action:         e.Action,
			ResourceType:   e.ResourceType,
			ResourceID:     e.ResourceID,
			Outcome:        e.Outcome,
			SourceIP:       canonicalIP,
			MetadataJSON:   metaBytes,
			OccurredAt:     now,
		})
		if err != nil {
			return err
		}

		_, err = tx.Exec(ctx, `
			INSERT INTO public.audit_logs (
				id, organization_id, chain_seq, hash_version, actor_user_id, action, resource_type, resource_id,
				outcome, source_ip, metadata, prev_hash, entry_hash, occurred_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		`, entryID, e.OrganizationID, nextSeq, HashVersionV2, e.ActorUserID, e.Action, e.ResourceType, e.ResourceID,
			e.Outcome, ipVal, metaBytes, prevHash, entryHash, now)
		return err
	})
	if err != nil {
		if s.Logger != nil {
			s.Logger.Error("audit_record_failed", "action", e.Action, "resource_type", e.ResourceType, "error", err.Error())
		}
		return err
	}

	// Best-effort external signed checkpoint anchoring (when configured).
	if len(s.CheckpointKey) == ed25519.PrivateKeySize && s.CheckpointSink != nil {
		cp, serr := SignCheckpoint(s.CheckpointKey, e.OrganizationID, nextSeq, entryHash, now)
		if serr == nil {
			if perr := s.CheckpointSink.PersistCheckpoint(ctx, cp); perr != nil && s.Logger != nil {
				s.Logger.Error("audit_checkpoint_persist_failed", "chain_seq", nextSeq, "error", perr.Error())
			}
		} else if s.Logger != nil {
			s.Logger.Error("audit_checkpoint_sign_failed", "chain_seq", nextSeq, "error", serr.Error())
		}
	}
	return nil
}

// VerifyChain reads an organization's audit records in chain order and validates integrity.
func (s *Service) VerifyChain(ctx context.Context, orgID uuid.UUID) (VerificationReport, error) {
	var records []ChainRecord
	err := s.DB.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, organization_id, chain_seq, hash_version, actor_user_id, action, resource_type,
			       resource_id, outcome, COALESCE(host(source_ip), ''), metadata, prev_hash, entry_hash, occurred_at
			FROM public.audit_logs
			WHERE organization_id = $1
			ORDER BY chain_seq ASC NULLS FIRST, occurred_at ASC, id ASC
		`, orgID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var rec ChainRecord
			if err := rows.Scan(
				&rec.ID, &rec.OrganizationID, &rec.ChainSeq, &rec.HashVersion, &rec.ActorUserID,
				&rec.Action, &rec.ResourceType, &rec.ResourceID, &rec.Outcome, &rec.SourceIP,
				&rec.MetadataJSON, &rec.PrevHash, &rec.EntryHash, &rec.OccurredAt,
			); err != nil {
				return err
			}
			records = append(records, rec)
		}
		return rows.Err()
	})
	if err != nil {
		return VerificationReport{Valid: false, FailureReason: "db_read_error"}, err
	}
	return VerifyEntries(records), nil
}

func (s *Service) List(ctx context.Context, orgID uuid.UUID, actionFilter string, limit int) ([]LogRecord, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	var rows []LogRecord
	err := s.DB.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		var r pgx.Rows
		var err error
		if actionFilter != "" {
			r, err = tx.Query(ctx, `
				SELECT id, chain_seq, hash_version, actor_user_id, action, resource_type, resource_id, outcome,
				       host(source_ip), metadata, encode(entry_hash, 'hex'), occurred_at
				FROM public.audit_logs
				WHERE organization_id = $1 AND action = $2
				ORDER BY chain_seq DESC NULLS LAST, occurred_at DESC
				LIMIT $3
			`, orgID, actionFilter, limit)
		} else {
			r, err = tx.Query(ctx, `
				SELECT id, chain_seq, hash_version, actor_user_id, action, resource_type, resource_id, outcome,
				       host(source_ip), metadata, encode(entry_hash, 'hex'), occurred_at
				FROM public.audit_logs
				WHERE organization_id = $1
				ORDER BY chain_seq DESC NULLS LAST, occurred_at DESC
				LIMIT $2
			`, orgID, limit)
		}
		if err != nil {
			return err
		}
		defer r.Close()

		for r.Next() {
			var rec LogRecord
			var rawMeta []byte
			if err := r.Scan(&rec.ID, &rec.ChainSeq, &rec.HashVersion, &rec.ActorUserID, &rec.Action, &rec.ResourceType,
				&rec.ResourceID, &rec.Outcome, &rec.SourceIP, &rawMeta, &rec.EntryHashHex, &rec.OccurredAt); err != nil {
				return err
			}
			if len(rawMeta) > 0 {
				if err := json.Unmarshal(rawMeta, &rec.Metadata); err != nil {
					return fmt.Errorf("corrupt audit metadata json for %s: %w", rec.ID, err)
				}
			}
			rows = append(rows, rec)
		}
		return r.Err()
	})
	return rows, err
}
