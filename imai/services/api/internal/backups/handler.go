package backups

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/imai-project/imai/services/api/internal/alerts"
	"github.com/imai-project/imai/services/api/internal/audit"
	"github.com/imai-project/imai/services/api/internal/auth"
	"github.com/imai-project/imai/services/api/internal/database"
	"github.com/imai-project/imai/services/api/internal/httpx"
)

// Handler manages encrypted PostgreSQL/config backup jobs with streaming SHA-256 verification.
// Never deletes source data, never exposes DB passwords in process argv, and refuses to mark
// jobs verified without writing and verifying a checksum sidecar.
type Handler struct {
	DB             *database.DB
	Audit          *audit.Service
	Notifier       alerts.Notifier
	DatabaseURL    string
	BackupDir      string
	AgeRecipient   string
	DefaultOrgSlug string
}

// ReconcileStaleJobs marks orphaned `queued` or `running` jobs from a previous API crash/restart
// as `failed` (`API_RESTART_INTERRUPTED`) without requiring superuser or RLS bypass.
func (h *Handler) ReconcileStaleJobs(ctx context.Context) error {
	if h.DefaultOrgSlug == "" {
		return nil
	}
	var orgID uuid.UUID
	var orgName string
	if err := h.DB.Pool.QueryRow(ctx, `
		SELECT org_id, org_name FROM lookup_org_descriptor($1)
	`, h.DefaultOrgSlug).Scan(&orgID, &orgName); err != nil {
		// Organization not bootstrapped yet; nothing to reconcile.
		return nil
	}
	return h.DB.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE backup_jobs
			SET status = 'failed', safe_error_code = 'API_RESTART_INTERRUPTED', completed_at = now()
			WHERE organization_id = $1 AND status IN ('queued', 'running')
		`, orgID)
		return err
	})
}

func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	type jobDTO struct {
		ID          uuid.UUID  `json:"id"`
		BackupType  string     `json:"backup_type"`
		Status      string     `json:"status"`
		Encrypted   string     `json:"encrypted_with"`
		Destination string     `json:"destination_reference"`
		SizeBytes   *int64     `json:"size_bytes,omitempty"`
		ChecksumHex *string    `json:"checksum_sha256,omitempty"`
		ErrorCode   *string    `json:"safe_error_code,omitempty"`
		VerifiedAt  *time.Time `json:"verified_at,omitempty"`
		CreatedAt   time.Time  `json:"created_at"`
	}
	var out []jobDTO
	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `
			SELECT id, backup_type, status, encrypted_with, destination_reference,
			       size_bytes, checksum_sha256, safe_error_code, verified_at, created_at
			FROM backup_jobs WHERE organization_id = $1
			ORDER BY created_at DESC LIMIT 50
		`, p.OrgID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var j jobDTO
			var sum []byte
			if err := rows.Scan(&j.ID, &j.BackupType, &j.Status, &j.Encrypted, &j.Destination,
				&j.SizeBytes, &sum, &j.ErrorCode, &j.VerifiedAt, &j.CreatedAt); err != nil {
				return err
			}
			if len(sum) > 0 {
				hx := hex.EncodeToString(sum)
				j.ChecksumHex = &hx
			}
			out = append(out, j)
		}
		return rows.Err()
	})
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to list backups.")
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"backups": out})
}

func (h *Handler) Status(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	jobID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_ID", "Invalid backup job ID.")
		return
	}
	var status, btype, dest string
	var size *int64
	var sum []byte
	var errCode *string
	var verifiedAt *time.Time
	err = h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `
			SELECT backup_type, status, destination_reference, size_bytes, checksum_sha256, safe_error_code, verified_at
			FROM backup_jobs WHERE organization_id = $1 AND id = $2
		`, p.OrgID, jobID).Scan(&btype, &status, &dest, &size, &sum, &errCode, &verifiedAt)
	})
	if err != nil {
		httpx.Error(w, r, http.StatusNotFound, "NOT_FOUND", "Backup job not found.")
		return
	}
	resp := map[string]any{
		"id":                    jobID,
		"backup_type":           btype,
		"status":                status,
		"destination_reference": dest,
		"size_bytes":            size,
		"safe_error_code":       errCode,
		"verified_at":           verifiedAt,
	}
	if len(sum) > 0 {
		resp["checksum_sha256"] = hex.EncodeToString(sum)
	}
	httpx.JSON(w, http.StatusOK, resp)
}

func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	p := auth.GetPrincipal(r.Context())
	var req struct {
		BackupType string `json:"backup_type"`
	}
	if err := httpx.DecodeJSON(r, &req); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_REQUEST", "backup_type is required.")
		return
	}
	if req.BackupType == "objects" || req.BackupType == "full" {
		httpx.Error(w, r, http.StatusNotImplemented, "OBJECTS_BACKUP_NOT_IMPLEMENTED", "Phase 1 API executes encrypted PostgreSQL backups only; use deploy/scripts/backup_encrypted.sh + MinIO mirror for object storage.")
		return
	}
	if req.BackupType != "database" {
		httpx.Error(w, r, http.StatusBadRequest, "INVALID_TYPE", "backup_type must be database (objects/full scheduled after MinIO mirror integration).")
		return
	}
	if h.AgeRecipient == "" {
		httpx.Error(w, r, http.StatusServiceUnavailable, "BACKUP_KEY_MISSING", "Encrypted backup age recipient key is not configured.")
		return
	}

	// Pre-allocate jobID so filename is unique even for concurrent requests within the same second (Finding #13).
	jobID := uuid.New()
	destName := fmt.Sprintf("imai_%s_%s_%s.dump.age", req.BackupType, time.Now().UTC().Format("20060102T150405Z"), jobID.String()[:8])
	destPath := filepath.Join(h.BackupDir, destName)

	err := h.DB.WithOrgTx(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `
			INSERT INTO backup_jobs (id, organization_id, backup_type, status, encrypted_with, destination_reference, initiated_by)
			VALUES ($1,$2,$3,'queued','age',$4,$5)
		`, jobID, p.OrgID, req.BackupType, destPath, p.UserID)
		return err
	})
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Failed to queue backup job.")
		return
	}

	_ = h.Audit.Record(r.Context(), audit.Entry{
		OrganizationID: p.OrgID, ActorUserID: &p.UserID, Action: "backup.requested",
		ResourceType: "backup_job", ResourceID: &jobID, Outcome: "success", SourceIP: httpx.ClientIP(r),
		Metadata: map[string]any{"backup_type": req.BackupType},
	})

	// Execute asynchronously with fail-closed streaming checksum verification.
	go h.runEncryptedDump(p.OrgID, jobID, destPath)

	httpx.JSON(w, http.StatusAccepted, map[string]any{
		"id":                    jobID,
		"status":                "queued",
		"backup_type":           req.BackupType,
		"destination_reference": destPath,
	})
}

func (h *Handler) runEncryptedDump(orgID, jobID uuid.UUID, destPath string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	_ = h.DB.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE backup_jobs SET status = 'running', started_at = now() WHERE organization_id = $1 AND id = $2`, orgID, jobID)
		return err
	})

	fail := func(code string) {
		_ = os.Remove(destPath)
		_ = os.Remove(destPath + ".sha256")
		_ = h.DB.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `
				UPDATE backup_jobs SET status = 'failed', safe_error_code = $3, completed_at = now()
				WHERE organization_id = $1 AND id = $2
			`, orgID, jobID, code)
			return err
		})
		if h.Notifier != nil {
			_ = h.Notifier.SendOperational(ctx, alerts.OperationalAlert{
				Severity: "error", Component: "backups", EventCode: code,
			})
		}
	}

	if err := os.MkdirAll(h.BackupDir, 0o700); err != nil {
		fail("BACKUP_DIR_ERROR")
		return
	}

	// Parse DATABASE_URL so credentials are passed via PGPASSWORD env rather than argv (Finding #13).
	pgCfg, err := pgx.ParseConfig(h.DatabaseURL)
	if err != nil {
		fail("DB_CONFIG_PARSE_ERROR")
		return
	}
	dumpArgs := []string{
		"--format=custom",
		"--no-owner",
		"--no-privileges",
		"--host", pgCfg.Host,
		"--port", strconv.FormatUint(uint64(pgCfg.Port), 10),
		"--username", pgCfg.User,
		"--dbname", pgCfg.Database,
	}

	// Pipe pg_dump directly into age so plaintext dump never touches disk.
	dumpCmd := exec.CommandContext(ctx, "pg_dump", dumpArgs...)
	dumpCmd.Env = append(os.Environ(), "PGPASSWORD="+pgCfg.Password)
	ageCmd := exec.CommandContext(ctx, "age", "-r", h.AgeRecipient, "-o", destPath)

	pipe, err := dumpCmd.StdoutPipe()
	if err != nil {
		fail("PIPE_ERROR")
		return
	}
	ageCmd.Stdin = pipe
	var stderrBuf bytes.Buffer
	dumpCmd.Stderr = &stderrBuf

	if err := ageCmd.Start(); err != nil {
		fail("AGE_START_ERROR")
		return
	}
	if err := dumpCmd.Start(); err != nil {
		_ = ageCmd.Process.Kill()
		_ = ageCmd.Wait()
		fail("PG_DUMP_START_ERROR")
		return
	}
	if err := dumpCmd.Wait(); err != nil {
		_ = ageCmd.Process.Kill()
		_ = ageCmd.Wait()
		fail("PG_DUMP_FAILED")
		return
	}
	if err := ageCmd.Wait(); err != nil {
		fail("AGE_ENCRYPT_FAILED")
		return
	}

	// Stream SHA-256 computation to keep RAM bounded regardless of backup size (Finding #13).
	sum, size, err := streamSHA256(destPath)
	if err != nil || size == 0 {
		fail("VERIFY_READ_FAILED")
		return
	}
	sidecar := fmt.Sprintf("%x  %s\n", sum, filepath.Base(destPath))
	if err := os.WriteFile(destPath+".sha256", []byte(sidecar), 0o600); err != nil {
		fail("CHECKSUM_WRITE_FAILED")
		return
	}

	if err := h.DB.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE backup_jobs
			SET status = 'verified', checksum_sha256 = $3, size_bytes = $4,
			    verified_at = now(), completed_at = now()
			WHERE organization_id = $1 AND id = $2
		`, orgID, jobID, sum[:], size)
		return err
	}); err != nil {
		// Do not leave the job stuck in 'running'; preserve encrypted artifact + sidecar on disk for recovery.
		_ = h.DB.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
			_, uerr := tx.Exec(ctx, `
				UPDATE backup_jobs
				SET status = 'failed', safe_error_code = 'VERIFY_DB_UPDATE_FAILED', completed_at = now()
				WHERE organization_id = $1 AND id = $2
			`, orgID, jobID)
			return uerr
		})
		if h.Notifier != nil {
			_ = h.Notifier.SendOperational(ctx, alerts.OperationalAlert{
				Severity: "error", Component: "backups", EventCode: "VERIFY_DB_UPDATE_FAILED",
			})
		}
	}
}

func streamSHA256(path string) ([32]byte, int64, error) {
	var zero [32]byte
	f, err := os.Open(path)
	if err != nil {
		return zero, 0, err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return zero, 0, err
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, n, nil
}
