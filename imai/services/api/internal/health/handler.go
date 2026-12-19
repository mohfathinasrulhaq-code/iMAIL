package health

import (
	"context"
	"fmt"
	"net/http"
	"syscall"
	"time"

	"github.com/imai-project/imai/services/api/internal/cache"
	"github.com/imai-project/imai/services/api/internal/database"
	"github.com/imai-project/imai/services/api/internal/httpx"
	"github.com/imai-project/imai/services/api/internal/storage"
)

type CheckResult struct {
	Status    string `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
}

type Handler struct {
	Version        string
	DB             *database.DB
	Redis          *cache.Redis
	S3             *storage.S3
	DiskPath       string
	DiskWarnFreeMB uint64
}

// Liveness handles GET /api/v1/server/health (public, minimal).
func (h *Handler) Liveness(w http.ResponseWriter, _ *http.Request) {
	httpx.JSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"version":   h.Version,
		"timestamp": httpx.NowUTC().Format(time.RFC3339),
	})
}

func (h *Handler) evaluateReadiness(ctx context.Context) (bool, map[string]CheckResult, uint64) {
	checks := make(map[string]CheckResult)
	allOK := true

	if lat, err := h.DB.Health(ctx); err != nil {
		checks["postgres"] = CheckResult{Status: "fail", LatencyMS: lat.Milliseconds()}
		allOK = false
	} else {
		checks["postgres"] = CheckResult{Status: "ok", LatencyMS: lat.Milliseconds()}
	}

	if lat, err := h.Redis.Health(ctx); err != nil {
		checks["redis"] = CheckResult{Status: "fail", LatencyMS: lat.Milliseconds()}
		allOK = false
	} else {
		checks["redis"] = CheckResult{Status: "ok", LatencyMS: lat.Milliseconds()}
	}

	if h.S3 != nil {
		if lat, err := h.S3.Health(ctx); err != nil {
			checks["object_storage"] = CheckResult{Status: "fail", LatencyMS: lat.Milliseconds()}
			allOK = false
		} else {
			checks["object_storage"] = CheckResult{Status: "ok", LatencyMS: lat.Milliseconds()}
		}
	}

	freeBytes := diskFreeBytes(h.DiskPath)
	diskStatus := "ok"
	if h.DiskWarnFreeMB > 0 && freeBytes > 0 && (freeBytes/(1024*1024)) < h.DiskWarnFreeMB {
		diskStatus = "fail"
		allOK = false
	}
	checks["disk"] = CheckResult{Status: diskStatus}

	return allOK, checks, freeBytes
}

// ReadinessPublic handles GET /api/v1/server/readiness (public, zero internal topology/latency disclosure).
func (h *Handler) ReadinessPublic(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	allOK, _, _ := h.evaluateReadiness(ctx)
	statusStr := "ready"
	httpCode := http.StatusOK
	if !allOK {
		statusStr = "degraded"
		httpCode = http.StatusServiceUnavailable
	}
	httpx.JSON(w, httpCode, map[string]any{
		"status":    statusStr,
		"timestamp": httpx.NowUTC().Format(time.RFC3339),
	})
}

// ReadinessDetailed handles GET /api/v1/admin/health (requires health.read auth).
func (h *Handler) ReadinessDetailed(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	allOK, checks, freeBytes := h.evaluateReadiness(ctx)
	statusStr := "ready"
	httpCode := http.StatusOK
	if !allOK {
		statusStr = "degraded"
		httpCode = http.StatusServiceUnavailable
	}

	httpx.JSON(w, httpCode, map[string]any{
		"status":          statusStr,
		"checks":          checks,
		"disk_free_bytes": freeBytes,
		"timestamp":       httpx.NowUTC().Format(time.RFC3339),
	})
}

// Metrics emits basic Prometheus-compatible text exposition (internal network only; blocked by Caddy).
func (h *Handler) Metrics(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	dbUp := 0
	if _, err := h.DB.Health(ctx); err == nil {
		dbUp = 1
	}
	redisUp := 0
	if _, err := h.Redis.Health(ctx); err == nil {
		redisUp = 1
	}
	free := diskFreeBytes(h.DiskPath)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = fmt.Fprintf(w,
		"# HELP imai_up Service up indicator\n# TYPE imai_up gauge\nimai_up 1\n"+
			"# HELP imai_postgres_up PostgreSQL reachable\n# TYPE imai_postgres_up gauge\nimai_postgres_up %d\n"+
			"# HELP imai_redis_up Redis reachable\n# TYPE imai_redis_up gauge\nimai_redis_up %d\n"+
			"# HELP imai_disk_free_bytes Free bytes on backup/data volume\n# TYPE imai_disk_free_bytes gauge\nimai_disk_free_bytes %d\n",
		dbUp, redisUp, free,
	)
}

func diskFreeBytes(path string) uint64 {
	if path == "" {
		path = "/"
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0
	}
	return stat.Bavail * uint64(stat.Bsize)
}
