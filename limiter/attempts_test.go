package limiter

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nauticana/keel/cache"
)

type failingCache struct{ cache.CacheService }

func (failingCache) IncrementWithTTL(context.Context, string, time.Duration) (int64, error) {
	return 0, errors.New("cache down")
}

func TestAttemptsTake(t *testing.T) {
	ctx := context.Background()
	a := Attempts{Cache: cache.NewMemoryCacheService(), Window: time.Minute, Max: 2, Scope: "promo"}
	for i := range 2 {
		if err := a.Take(ctx, "rider-1"); err != nil {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	err := a.Take(ctx, "rider-1")
	limit, ok := errors.AsType[*LimitError](err)
	if !ok || !errors.Is(err, ErrRateLimited) || limit.Scope != "promo" || limit.ErrorHeaders().Get("Retry-After") != "60" {
		t.Fatalf("third attempt: %v, want a rate limit with Retry-After 60", err)
	}
	if err := a.Take(ctx, "rider-2"); err != nil {
		t.Fatalf("another subject: %v", err)
	}
}

func TestAttemptsFailsClosed(t *testing.T) {
	ctx := context.Background()
	if err := (Attempts{Cache: failingCache{}, Window: time.Minute, Max: 1, Scope: "s"}).Take(ctx, "x"); err == nil || errors.Is(err, ErrRateLimited) {
		t.Fatalf("cache error: %v, want it returned", err)
	}
	for name, a := range map[string]Attempts{
		"no cache":  {Window: time.Minute, Max: 1, Scope: "s"},
		"no window": {Cache: failingCache{}, Max: 1, Scope: "s"},
		"no max":    {Cache: failingCache{}, Window: time.Minute, Scope: "s"},
		"no scope":  {Cache: failingCache{}, Window: time.Minute, Max: 1},
	} {
		if err := a.Take(ctx, "x"); !errors.Is(err, ErrInvalidSubject) {
			t.Errorf("%s: %v, want ErrInvalidSubject", name, err)
		}
	}
	if err := (Attempts{Cache: failingCache{}, Window: time.Minute, Max: 1, Scope: "s"}).Take(ctx, ""); !errors.Is(err, ErrInvalidSubject) {
		t.Errorf("blank subject: %v", err)
	}
}
