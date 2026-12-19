package config

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds validated runtime configuration loaded strictly from env / secret files.
type Config struct {
	Env                   string
	LogLevel              string
	HTTPListen            string
	OrgSlug               string
	ServerID              string
	LANBaseURL            string
	RemoteBaseURL         string
	DatabaseURL           string
	RedisURL              string
	S3Endpoint            string
	S3Region              string
	S3AccessKey           string
	S3SecretKey           string
	S3UseSSL              bool
	BackupDir             string
	BackupAgeRecipient    string
	ServerIdentityPrivKey ed25519.PrivateKey
	JWTSigningPrivKey     ed25519.PrivateKey
	MasterKEK             []byte
	AttendancePepper      []byte
	AccessTokenTTL        time.Duration
	RefreshTokenTTL       time.Duration
	RequireMFAPrivileged  bool
	MaxArgon2Concurrency  int
	DiskWarnThresholdMB   uint64
}

func (c *Config) IsProduction() bool {
	return strings.EqualFold(c.Env, "production") || strings.EqualFold(c.Env, "prod")
}

// Load reads env vars and Docker secret files, rejecting unsafe configs in production.
func Load() (*Config, error) {
	cfg := &Config{
		Env:                  getEnv("IMAI_ENV", "production"),
		LogLevel:             getEnv("IMAI_LOG_LEVEL", "info"),
		HTTPListen:           getEnv("IMAI_HTTP_LISTEN", ":8080"),
		OrgSlug:              getEnv("IMAI_ORG_SLUG", "default-org"),
		ServerID:             getEnv("IMAI_SERVER_ID", ""),
		LANBaseURL:           strings.TrimRight(os.Getenv("IMAI_LAN_BASE_URL"), "/"),
		RemoteBaseURL:        strings.TrimRight(os.Getenv("IMAI_REMOTE_BASE_URL"), "/"),
		DatabaseURL:          os.Getenv("DATABASE_URL"),
		RedisURL:             os.Getenv("REDIS_URL"),
		S3Endpoint:           os.Getenv("S3_ENDPOINT"),
		S3Region:             getEnv("S3_REGION", "us-east-1"),
		S3AccessKey:          os.Getenv("S3_ACCESS_KEY"),
		S3SecretKey:          os.Getenv("S3_SECRET_KEY"),
		S3UseSSL:             getBool("S3_USE_SSL", false),
		BackupDir:            getEnv("IMAI_BACKUP_DIR", "/var/lib/imai/backups"),
		AccessTokenTTL:       time.Duration(getInt("IMAI_ACCESS_TOKEN_TTL_MIN", 15)) * time.Minute,
		RefreshTokenTTL:      time.Duration(getInt("IMAI_REFRESH_TOKEN_TTL_DAYS", 14)) * 24 * time.Hour,
		RequireMFAPrivileged: getBool("IMAI_REQUIRE_MFA_PRIVILEGED", true),
		MaxArgon2Concurrency: getInt("IMAI_MAX_ARGON2_CONCURRENCY", 4),
		DiskWarnThresholdMB:  uint64(getInt("IMAI_DISK_WARN_MB", 2048)),
	}

	if cfg.DatabaseURL == "" {
		return nil, errors.New("DATABASE_URL is required")
	}
	if cfg.RedisURL == "" {
		return nil, errors.New("REDIS_URL is required")
	}
	if cfg.IsProduction() {
		if strings.Contains(strings.ToUpper(cfg.DatabaseURL), "CHANGE_ME") ||
			strings.Contains(strings.ToUpper(cfg.RedisURL), "CHANGE_ME") ||
			strings.Contains(strings.ToUpper(cfg.S3SecretKey), "CHANGE_ME") {
			return nil, errors.New("refusing to start in production with placeholder CHANGE_ME credentials")
		}
		if cfg.LANBaseURL == "" && cfg.RemoteBaseURL == "" {
			return nil, errors.New("at least one of IMAI_LAN_BASE_URL or IMAI_REMOTE_BASE_URL is required in production")
		}
		if rootUser := strings.TrimSpace(os.Getenv("MINIO_ROOT_USER")); rootUser != "" && cfg.S3AccessKey == rootUser {
			return nil, errors.New("refusing to start in production with MINIO_ROOT_USER as API S3_ACCESS_KEY; use a bucket-scoped service account")
		}
		if rootPass := strings.TrimSpace(os.Getenv("MINIO_ROOT_PASSWORD")); rootPass != "" && cfg.S3SecretKey == rootPass {
			return nil, errors.New("refusing to start in production with MINIO_ROOT_PASSWORD as API S3_SECRET_KEY; use a bucket-scoped service account")
		}
	}

	var err error
	if cfg.ServerIdentityPrivKey, err = loadEd25519Key("IMAI_SERVER_IDENTITY_KEY_FILE", "/run/secrets/server_ed25519_key"); err != nil {
		return nil, fmt.Errorf("server identity key: %w", err)
	}
	if cfg.JWTSigningPrivKey, err = loadEd25519Key("IMAI_JWT_SIGNING_KEY_FILE", "/run/secrets/jwt_ed25519_key"); err != nil {
		return nil, fmt.Errorf("jwt signing key: %w", err)
	}
	if cfg.MasterKEK, err = loadHexSecret("IMAI_MASTER_KEK_FILE", "/run/secrets/master_kek", 32); err != nil {
		return nil, fmt.Errorf("master KEK: %w", err)
	}
	if cfg.AttendancePepper, err = loadHexSecret("IMAI_ATTENDANCE_PEPPER_FILE", "/run/secrets/attendance_pepper", 32); err != nil {
		return nil, fmt.Errorf("attendance pepper: %w", err)
	}

	ageFile := getEnv("IMAI_BACKUP_AGE_RECIPIENT_FILE", "/run/secrets/backup_age_recipient")
	if b, err := os.ReadFile(ageFile); err == nil {
		cfg.BackupAgeRecipient = strings.TrimSpace(string(b))
	} else if cfg.IsProduction() {
		return nil, fmt.Errorf("backup age recipient file unreadable in production: %w", err)
	}

	if cfg.MaxArgon2Concurrency < 1 || cfg.MaxArgon2Concurrency > 32 {
		cfg.MaxArgon2Concurrency = 4
	}
	return cfg, nil
}

func loadEd25519Key(envKey, fallbackPath string) (ed25519.PrivateKey, error) {
	seed, err := loadHexSecret(envKey, fallbackPath, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func loadHexSecret(envKey, fallbackPath string, expectedLen int) ([]byte, error) {
	path := getEnv(envKey, fallbackPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	dec, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("invalid hex in %s: %w", path, err)
	}
	if len(dec) != expectedLen {
		return nil, fmt.Errorf("expected %d bytes in %s, got %d", expectedLen, path, len(dec))
	}
	return dec, nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func getBool(key string, fallback bool) bool {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}
