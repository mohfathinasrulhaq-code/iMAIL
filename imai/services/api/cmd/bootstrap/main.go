package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/imai-project/imai/services/api/internal/auth"
	"github.com/imai-project/imai/services/api/internal/config"
	"github.com/imai-project/imai/services/api/internal/database"
	"github.com/imai-project/imai/services/api/internal/serverid"
)

// Bootstrap command initializes a fresh self-hosted organization, seeds the 4 system roles,
// registers the Ed25519 server identity fingerprint, and provisions the first Owner account.
//
// IMPORTANT: Run this ONE-TIME setup command using the schema-owner database credentials
// (e.g. POSTGRES_ADMIN_USER), NOT the runtime non-superuser `imai_app` role.
//
// Usage:
//   BOOTSTRAP_OWNER_USERNAME=owner BOOTSTRAP_OWNER_PASSWORD=... /app/imai-bootstrap
func main() {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		os.Exit(1)
	}
	if cfg.IsProduction() {
		if sid, err := uuid.Parse(cfg.ServerID); err != nil || sid == uuid.Nil {
			fmt.Fprintln(os.Stderr, "IMAI_SERVER_ID must be a valid non-nil UUID in production")
			os.Exit(1)
		}
	}

	ownerUser := os.Getenv("BOOTSTRAP_OWNER_USERNAME")
	ownerPass := os.Getenv("BOOTSTRAP_OWNER_PASSWORD")
	orgName := os.Getenv("BOOTSTRAP_ORG_NAME")
	if orgName == "" {
		orgName = "My Organization"
	}
	if ownerUser == "" || ownerPass == "" {
		fmt.Fprintln(os.Stderr, "BOOTSTRAP_OWNER_USERNAME and BOOTSTRAP_OWNER_PASSWORD are required")
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	db, err := database.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "db error:", err)
		os.Exit(1)
	}
	defer db.Close()

	hasher := auth.NewPasswordHasher(2)
	passHash, err := hasher.Hash(ctx, ownerPass)
	if err != nil {
		fmt.Fprintln(os.Stderr, "password error:", err)
		os.Exit(1)
	}
	identity := serverid.NewIdentity(cfg.ServerIdentityPrivKey)

	var orgID uuid.UUID
	err = db.Pool.QueryRow(ctx, `
		INSERT INTO organizations (slug, name) VALUES ($1,$2)
		ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name
		RETURNING id
	`, cfg.OrgSlug, orgName).Scan(&orgID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "org insert error:", err)
		os.Exit(1)
	}

	ownerStatus := "created"
	err = db.WithOrgTx(ctx, orgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO organization_settings (organization_id) VALUES ($1)
			ON CONFLICT (organization_id) DO NOTHING
		`, orgID); err != nil {
			return fmt.Errorf("organization_settings: %w", err)
		}
		if _, err := tx.Exec(ctx, `SELECT seed_organization_roles($1)`, orgID); err != nil {
			return fmt.Errorf("seed_organization_roles: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO server_identities (organization_id, key_version, public_key_ed25519, fingerprint_sha256, private_key_ref, lan_base_url, remote_base_url)
			VALUES ($1, 1, $2, $3, 'docker-secret:server_ed25519_key', NULLIF($4,''), NULLIF($5,''))
			ON CONFLICT (organization_id, key_version) DO NOTHING
		`, orgID, identity.PublicKeyBytes(), identity.Fingerprint(), cfg.LANBaseURL, cfg.RemoteBaseURL); err != nil {
			return fmt.Errorf("server_identities: %w", err)
		}

		var userID uuid.UUID
		err := tx.QueryRow(ctx, `
			INSERT INTO users (organization_id, username, password_hash, status, must_change_password)
			VALUES ($1,$2,$3,'active',true)
			ON CONFLICT (organization_id, username) DO NOTHING
			RETURNING id
		`, orgID, ownerUser, passHash).Scan(&userID)
		if errors.Is(err, pgx.ErrNoRows) {
			ownerStatus = "already_exists"
			// Verify existing owner still has org-scoped owner role rather than failing silently.
			if err := tx.QueryRow(ctx, `
				SELECT id FROM users WHERE organization_id = $1 AND username = $2
			`, orgID, ownerUser).Scan(&userID); err != nil {
				return fmt.Errorf("lookup existing owner: %w", err)
			}
			var roleCount int
			if err := tx.QueryRow(ctx, `
				SELECT count(*) FROM user_roles ur
				JOIN roles r ON r.organization_id = ur.organization_id AND r.id = ur.role_id
				WHERE ur.organization_id = $1 AND ur.user_id = $2 AND r.role_key = 'owner' AND ur.scope_type = 'organization'
			`, orgID, userID).Scan(&roleCount); err != nil {
				return fmt.Errorf("verify existing owner role: %w", err)
			}
			if roleCount == 0 {
				return errors.New("existing bootstrap user lacks org-scoped owner role")
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("insert owner user: %w", err)
		}

		if _, err := tx.Exec(ctx, `
			INSERT INTO employees (organization_id, user_id, employee_code, full_name)
			VALUES ($1,$2,'OWNER-001','Organization Owner')
			ON CONFLICT (organization_id, employee_code) DO NOTHING
		`, orgID, userID); err != nil {
			return fmt.Errorf("insert owner employee: %w", err)
		}

		tag, err := tx.Exec(ctx, `
			INSERT INTO user_roles (organization_id, user_id, role_id, scope_type)
			SELECT $1, $2, id, 'organization' FROM roles WHERE organization_id = $1 AND role_key = 'owner'
			ON CONFLICT DO NOTHING
		`, orgID, userID)
		if err != nil {
			return fmt.Errorf("assign owner role: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return errors.New("owner role assignment failed (missing seeded owner role)")
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "bootstrap tx error:", err)
		os.Exit(1)
	}
	fmt.Printf("BOOTSTRAP_OK org_id=%s owner_status=%s server_fp=%s\n", orgID, ownerStatus, identity.Fingerprint())
}
