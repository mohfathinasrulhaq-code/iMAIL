package cache

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestNilRedisFailsClosedWithErrUnavailable(t *testing.T) {
	var r *Redis
	ctx := context.Background()

	if allowed, _, err := r.AllowRateLimit(ctx, "rl:test", 5, time.Minute); !errors.Is(err, ErrUnavailable) || allowed {
		t.Fatalf("expected (false, ErrUnavailable) on nil Redis, got allowed=%v err=%v", allowed, err)
	}
	if err := r.StoreMFAChallenge(ctx, "jti", "uid", time.Minute); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable from StoreMFAChallenge, got %v", err)
	}
	if ok, err := r.ConsumeMFAChallenge(ctx, "jti"); !errors.Is(err, ErrUnavailable) || ok {
		t.Fatalf("expected (false, ErrUnavailable) from ConsumeMFAChallenge, got ok=%v err=%v", ok, err)
	}
	if err := r.PublishSessionRevoked(ctx, "sid"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable from PublishSessionRevoked, got %v", err)
	}
	if _, err := r.Health(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable from Health, got %v", err)
	}

	empty := &Redis{}
	if allowed, _, err := empty.AllowRateLimit(ctx, "rl:test", 5, time.Minute); !errors.Is(err, ErrUnavailable) || allowed {
		t.Fatalf("expected (false, ErrUnavailable) on nil Client, got allowed=%v err=%v", allowed, err)
	}
}

func TestWithBoundedTimeoutPreservesShorterDeadline(t *testing.T) {
	ctx, cancel := withBoundedTimeout(context.Background())
	defer cancel()
	dl, ok := ctx.Deadline()
	if !ok {
		t.Fatal("expected bounded deadline when caller context has none")
	}
	if remaining := time.Until(dl); remaining <= 0 || remaining > defaultLimiterTimeout+200*time.Millisecond {
		t.Fatalf("unexpected bounded timeout remaining: %v", remaining)
	}

	shortBase, shortCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer shortCancel()
	wantDL, _ := shortBase.Deadline()
	gotCtx, gotCancel := withBoundedTimeout(shortBase)
	defer gotCancel()
	gotDL, _ := gotCtx.Deadline()
	if !gotDL.Equal(wantDL) {
		t.Fatalf("expected shorter caller deadline %v to be preserved, got %v", wantDL, gotDL)
	}
}
