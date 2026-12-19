package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/imai-project/imai/services/api/internal/alerts"
	"github.com/imai-project/imai/services/api/internal/audit"
	"github.com/imai-project/imai/services/api/internal/audithttp"
	"github.com/imai-project/imai/services/api/internal/auth"
	"github.com/imai-project/imai/services/api/internal/backups"
	"github.com/imai-project/imai/services/api/internal/cache"
	"github.com/imai-project/imai/services/api/internal/config"
	"github.com/imai-project/imai/services/api/internal/database"
	"github.com/imai-project/imai/services/api/internal/employees"
	"github.com/imai-project/imai/services/api/internal/health"
	"github.com/imai-project/imai/services/api/internal/httpx"
	"github.com/imai-project/imai/services/api/internal/logging"
	"github.com/imai-project/imai/services/api/internal/organization"
	"github.com/imai-project/imai/services/api/internal/pairing"
	"github.com/imai-project/imai/services/api/internal/rbac"
	"github.com/imai-project/imai/services/api/internal/serverid"
	"github.com/imai-project/imai/services/api/internal/storage"
)

var version = "1.0.0-phase1"

func main() {
	cfg, err := config.Load()
	if err != nil {
		log := logging.New("error")
		log.Error("config_load_failed", "error", err.Error())
		os.Exit(1)
	}
	logger := logging.New(cfg.LogLevel)

	// Fail closed in production if IMAI_SERVER_ID is unset, nil UUID, or malformed (Finding #11).
	serverID, err := uuid.Parse(cfg.ServerID)
	if err != nil || serverID == uuid.Nil {
		if cfg.IsProduction() {
			logger.Error("invalid_server_id", "error", "IMAI_SERVER_ID must be a valid non-nil UUID in production")
			os.Exit(1)
		}
		serverID = uuid.NewSHA1(uuid.NameSpaceDNS, []byte(cfg.OrgSlug))
		logger.Warn("using_dev_server_id_fallback", "server_id", serverID.String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	db, err := database.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("postgres_connect_failed", "error", err.Error())
		os.Exit(1)
	}
	defer db.Close()

	// Verify runtime database role is NOT superuser and does NOT bypass RLS (Finding #2).
	var dbRole string
	var isPriv bool
	if err := db.Pool.QueryRow(ctx, `
		SELECT current_user, (rolsuper OR rolbypassrls)
		FROM pg_roles
		WHERE rolname = current_user
	`).Scan(&dbRole, &isPriv); err != nil {
		logger.Error("db_role_check_failed", "error", err.Error())
		os.Exit(1)
	}
	if isPriv {
		if cfg.IsProduction() {
			logger.Error("unsafe_db_role", "role", dbRole, "error", "API must run as non-superuser NOBYPASSRLS role (imai_app) in production")
			os.Exit(1)
		}
		logger.Warn("unsafe_dev_db_role", "role", dbRole)
	}

	rdb, err := cache.Connect(ctx, cfg.RedisURL)
	if err != nil {
		logger.Error("redis_connect_failed", "error", err.Error())
		os.Exit(1)
	}
	defer func() { _ = rdb.Close() }()

	var s3 *storage.S3
	if cfg.S3Endpoint != "" {
		s3, err = storage.Connect(cfg.S3Endpoint, cfg.S3AccessKey, cfg.S3SecretKey, cfg.S3Region, cfg.S3UseSSL)
		if err != nil {
			logger.Error("s3_connect_failed", "error", err.Error())
			os.Exit(1)
		}
	}

	identity := serverid.NewIdentity(cfg.ServerIdentityPrivKey)
	hasher := auth.NewPasswordHasher(cfg.MaxArgon2Concurrency)
	tokens := auth.NewTokenManager(cfg.JWTSigningPrivKey, cfg.AccessTokenTTL, cfg.MasterKEK)
	auditSvc := &audit.Service{DB: db, Logger: logger}
	notifier := &alerts.LogNotifier{Logger: logger}

	authMW := &auth.Middleware{
		Tokens:               tokens,
		DB:                   db,
		RequireMFAPrivileged: cfg.RequireMFAPrivileged,
	}
	authH := &auth.Handler{
		DB: db, Redis: rdb, Hasher: hasher, Tokens: tokens, Audit: auditSvc,
		DefaultOrgSlug: cfg.OrgSlug, RefreshTTL: cfg.RefreshTokenTTL, AccessTTL: cfg.AccessTokenTTL,
		RequireMFAPrivileged: cfg.RequireMFAPrivileged,
	}
	pairH := &pairing.Handler{
		DB: db, Redis: rdb, Identity: identity, Audit: auditSvc, ServerID: serverID,
		DefaultOrgSlug: cfg.OrgSlug, Version: version,
		LANBaseURL: cfg.LANBaseURL, RemoteBaseURL: cfg.RemoteBaseURL,
	}
	healthH := &health.Handler{
		Version: version, DB: db, Redis: rdb, S3: s3,
		DiskPath: cfg.BackupDir, DiskWarnFreeMB: cfg.DiskWarnThresholdMB,
	}
	orgH := &organization.Handler{DB: db, Audit: auditSvc}
	empH := &employees.Handler{DB: db, Redis: rdb, Hasher: hasher, Audit: auditSvc}
	rbacH := &rbac.Handler{DB: db, Redis: rdb, Audit: auditSvc}
	auditH := &audithttp.Handler{Service: auditSvc}
	backupH := &backups.Handler{
		DB: db, Audit: auditSvc, Notifier: notifier,
		DatabaseURL: cfg.DatabaseURL, BackupDir: cfg.BackupDir,
		AgeRecipient: cfg.BackupAgeRecipient, DefaultOrgSlug: cfg.OrgSlug,
	}

	if err := backupH.ReconcileStaleJobs(ctx); err != nil {
		logger.Warn("backup_reconcile_failed", "error", err.Error())
	}

	r := chi.NewRouter()
	r.Use(httpx.RequestIDMiddleware)
	r.Use(httpx.SecurityHeaders)
	r.Use(httpx.LimitBody(2 * 1024 * 1024))

	// Phase 0 preserved root discovery endpoint
	r.Get("/.well-known/imai-server", pairH.Descriptor)
	r.Get("/metrics", healthH.Metrics) // Exposed on internal network only (blocked 404 by Caddy)

	r.Route("/api/v1", func(api chi.Router) {
		// Public discovery, health & enrollment
		api.Get("/server/info", pairH.Descriptor)
		api.Get("/server/descriptor", pairH.Descriptor) // deprecated alias
		api.Get("/server/health", healthH.Liveness)
		api.Get("/server/readiness", healthH.ReadinessPublic)
		api.Post("/enrollments/accept", pairH.AcceptEnrollment)

		// Public auth endpoints (strictly NO public registration!)
		api.Post("/auth/login", authH.Login)
		api.Post("/auth/refresh", authH.Refresh)
		api.Post("/auth/mfa/verify", authH.VerifyMFA)

		// Authenticated endpoints
		api.Group(func(priv chi.Router) {
			priv.Use(authMW.RequireAuth)

			priv.Post("/auth/logout", authH.Logout)
			priv.Post("/auth/password/change", authH.ChangePassword)
			priv.Post("/auth/mfa/enroll", authH.EnrollMFA)
			priv.Post("/auth/mfa/enroll/confirm", authH.ConfirmMFAEnrollment)
			priv.Get("/auth/sessions", authH.ListSessions)
			priv.Delete("/auth/sessions/{id}", authH.RevokeSession)
			priv.Get("/me/sessions", authH.ListSessions)         // deprecated alias
			priv.Delete("/me/sessions/{id}", authH.RevokeSession) // deprecated alias

			priv.Get("/me", empH.Me)
			priv.Get("/me/devices", authH.ListMyDevices)
			priv.Delete("/me/devices/{id}", authH.RevokeDevice)

			priv.Get("/organization", orgH.GetOrganization)
			priv.With(authMW.RequirePermission("org.manage", true)).Patch("/organization", orgH.UpdateOrganization)

			priv.Get("/departments", orgH.ListDepartments)
			priv.With(authMW.RequirePermission("departments.manage", false)).Post("/departments", orgH.CreateDepartment)
			priv.Get("/positions", orgH.ListPositions)
			priv.With(authMW.RequirePermission("departments.manage", false)).Post("/positions", orgH.CreatePosition)
			priv.Get("/teams", orgH.ListTeams)
			priv.With(authMW.RequirePermission("teams.manage", false)).Post("/teams", orgH.CreateTeam)

			// Pairing bundle generation (complementary to /enrollments/accept)
			priv.With(authMW.RequirePermission("users.manage", true)).Post("/server/pairing", pairH.CreatePairing)
			priv.With(authMW.RequirePermission("users.manage", true)).Post("/admin/enrollment-tokens", pairH.CreatePairing)

			// Employee management (admin-managed identities only)
			priv.With(authMW.RequirePermission("users.manage", false)).Get("/employees", empH.List)
			priv.With(authMW.RequirePermission("users.manage", false)).Post("/employees", empH.Create)
			priv.Get("/employees/{id}", empH.Get)
			priv.With(authMW.RequirePermission("users.manage", false)).Patch("/employees/{id}", empH.Update)
			priv.With(authMW.RequirePermission("users.suspend", true)).Post("/employees/{id}/deactivate", empH.Deactivate)
			priv.With(authMW.RequirePermission("users.suspend", true)).Post("/employees/{id}/suspend", empH.Suspend)
			priv.With(authMW.RequirePermission("users.suspend", true)).Post("/employees/{id}/reactivate", empH.Reactivate)

			// RBAC management
			priv.With(authMW.RequirePermission("roles.manage", true)).Get("/roles", rbacH.ListRoles)
			priv.With(authMW.RequirePermission("roles.manage", true)).Post("/roles", rbacH.CreateRole)
			priv.With(authMW.RequirePermission("roles.manage", true)).Put("/users/{id}/roles", rbacH.AssignUserRoles)

			// Audit logs (canonical + Phase 0 alias)
			priv.With(authMW.RequirePermission("audit.read", true)).Get("/audit-logs", auditH.ListLogs)
			priv.With(authMW.RequirePermission("audit.read", true)).Get("/admin/audit-logs", auditH.ListLogs)

			// Detailed admin health snapshot
			priv.With(authMW.RequirePermission("health.read", false)).Get("/admin/health", healthH.ReadinessDetailed)

			// Encrypted backups (canonical + Phase 0 alias)
			priv.With(authMW.RequirePermission("backups.manage", true)).Get("/backups", backupH.List)
			priv.With(authMW.RequirePermission("backups.manage", true)).Post("/backups", backupH.Create)
			priv.With(authMW.RequirePermission("backups.manage", true)).Get("/backups/{id}/status", backupH.Status)
			priv.With(authMW.RequirePermission("backups.manage", true)).Post("/admin/backups/run", backupH.Create)
		})
	})

	srv := &http.Server{
		Addr:              cfg.HTTPListen,
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	logger.Info("imai_api_starting", "version", version, "listen", cfg.HTTPListen, "env", cfg.Env, "db_role", dbRole, "server_fp", identity.Fingerprint())

	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("http_server_failed", "error", err.Error())
			os.Exit(1)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	_ = srv.Shutdown(shutCtx)
	logger.Info("imai_api_stopped")
}
