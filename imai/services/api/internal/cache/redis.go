package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// RateLimiter abstracts fixed-window request throttling so handlers fail closed
// on backend errors and remain unit-testable without a live Redis server.
type RateLimiter interface {
	AllowRateLimit(ctx context.Context, key string, limit int64, window time.Duration) (bool, int, error)
}

var (
	// ErrUnavailable is returned when the Redis client is nil/uninitialized.
	ErrUnavailable = errors.New("redis client unavailable")
	// defaultLimiterTimeout bounds rate-limit RPC latency so outages fail closed promptly.
	defaultLimiterTimeout = 2 * time.Second
)

type Redis struct {
	Client *redis.Client
}

func Connect(ctx context.Context, url string) (*Redis, error) {
	opts, err := redis.ParseURL(url)
	if err != nil {
		return nil, fmt.Errorf("parse redis url: %w", err)
	}
	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return &Redis{Client: client}, nil
}

func (r *Redis) Close() error {
	if r == nil || r.Client == nil {
		return nil
	}
	return r.Client.Close()
}

func (r *Redis) Health(ctx context.Context) (time.Duration, error) {
	start := time.Now()
	if r == nil || r.Client == nil {
		return time.Since(start), ErrUnavailable
	}
	err := r.Client.Ping(ctx).Err()
	return time.Since(start), err
}

func withBoundedTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultLimiterTimeout)
}

// Atomic fixed-window Lua script: sets EXPIRE ONLY when count == 1 so repeated
// requests never reset the window indefinitely (fixes audit Finding #6).
var fixedWindowScript = redis.NewScript(`
local current = redis.call("INCR", KEYS[1])
if current == 1 then
  redis.call("EXPIRE", KEYS[1], ARGV[1])
end
local ttl = redis.call("TTL", KEYS[1])
return {current, ttl}
`)

func (r *Redis) AllowRateLimit(ctx context.Context, key string, limit int64, window time.Duration) (bool, int, error) {
	if r == nil || r.Client == nil {
		return false, 0, ErrUnavailable
	}
	secs := int64(window.Seconds())
	if secs < 1 {
		secs = 1
	}
	rctx, cancel := withBoundedTimeout(ctx)
	defer cancel()

	res, err := fixedWindowScript.Run(rctx, r.Client, []string{key}, secs).Int64Slice()
	if err != nil || len(res) != 2 {
		if err == nil {
			err = errors.New("unexpected rate limit script reply")
		}
		return false, 0, fmt.Errorf("rate limit script: %w", err)
	}
	count, ttl := res[0], res[1]
	if count > limit {
		if ttl < 1 {
			ttl = 1
		}
		return false, int(ttl), nil
	}
	return true, 0, nil
}

// StoreMFAChallenge stores a single-use challenge JTI in Redis with TTL (Finding #4).
func (r *Redis) StoreMFAChallenge(ctx context.Context, jti, userID string, ttl time.Duration) error {
	if r == nil || r.Client == nil {
		return ErrUnavailable
	}
	rctx, cancel := withBoundedTimeout(ctx)
	defer cancel()
	return r.Client.Set(rctx, "mfa:chal:"+jti, userID, ttl).Err()
}

// ConsumeMFAChallenge atomically retrieves and deletes the challenge JTI (GETDEL).
// Returns (false, nil) for expired/replayed JTIs and (false, err) on Redis failure.
func (r *Redis) ConsumeMFAChallenge(ctx context.Context, jti string) (bool, error) {
	if r == nil || r.Client == nil {
		return false, ErrUnavailable
	}
	rctx, cancel := withBoundedTimeout(ctx)
	defer cancel()
	val, err := r.Client.GetDel(rctx, "mfa:chal:"+jti).Result()
	if err == redis.Nil {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return val != "", nil
}

func (r *Redis) PublishSessionRevoked(ctx context.Context, sessionID string) error {
	if r == nil || r.Client == nil {
		return ErrUnavailable
	}
	rctx, cancel := withBoundedTimeout(ctx)
	defer cancel()
	return r.Client.Publish(rctx, "imai:ctrl:session_revoked", sessionID).Err()
}
