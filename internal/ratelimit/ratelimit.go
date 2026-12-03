// Package ratelimit implements a per-identity token bucket.
//
// The limiter only produces numbers; the decision to reject a call is made in
// Rego (reason "rate_limited"), so the budget is visible in the same audit trail
// as every other policy outcome.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter is a token bucket per key. A limit of zero disables limiting.
type Limiter struct {
	mu     sync.Mutex
	limit  float64
	window time.Duration
	bucket map[string]*bucket
	now    func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New creates a limiter allowing limit calls per window per key.
func New(limit int, window time.Duration) *Limiter {
	return &Limiter{
		limit:  float64(limit),
		window: window,
		bucket: make(map[string]*bucket),
		now:    time.Now,
	}
}

// Allow charges one call to key and reports whether it fits in the budget.
// Denied calls are charged too, so a misbehaving agent cannot retry for free.
func (l *Limiter) Allow(key string) (allowed bool, remaining float64, retryAfter time.Duration) {
	if l.limit <= 0 || l.window <= 0 {
		return true, -1, 0
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b, ok := l.bucket[key]
	if !ok {
		b = &bucket{tokens: l.limit, last: now}
		l.bucket[key] = b
	}

	ratePerSecond := l.limit / l.window.Seconds()
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(l.limit, b.tokens+elapsed*ratePerSecond)
		b.last = now
	}

	if b.tokens < 1 {
		need := (1 - b.tokens) / ratePerSecond
		return false, 0, time.Duration(need * float64(time.Second))
	}

	b.tokens--
	return true, b.tokens, 0
}

// Limit reports the configured burst size (calls per window).
func (l *Limiter) Limit() int {
	return int(l.limit)
}
