package limiter

import (
	"context"
	"fmt"
	"time"

	"github.com/nauticana/keel/cache"
)

// Attempts allows Max attempts per subject in a Window that starts at the
// subject's first attempt. Scope names the counter and prefixes its cache key.
type Attempts struct {
	Cache  cache.CacheService
	Window time.Duration
	Max    int64
	Scope  string
}

// Take counts one attempt and returns a *LimitError once subject is over Max.
// A cache failure is returned, so the caller refuses the attempt.
func (a Attempts) Take(ctx context.Context, subject string) error {
	if a.Cache == nil || a.Window <= 0 || a.Max <= 0 || a.Scope == "" || subject == "" {
		return ErrInvalidSubject
	}
	count, err := a.Cache.IncrementWithTTL(ctx, "attempts:"+a.Scope+":"+subject, a.Window)
	if err != nil {
		return fmt.Errorf("limiter: count %s attempt: %w", a.Scope, err)
	}
	if count > a.Max {
		return &LimitError{Err: ErrRateLimited, Scope: a.Scope, After: a.Window}
	}
	return nil
}
