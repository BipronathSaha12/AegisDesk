package ratelimit

import (
	"fmt"
	"sync"
	"time"

	"github.com/aegisdesk/server-go/internal/storage"
)

type bucket struct {
	tokens      float64
	lastRefill  time.Time
	failures    uint32
	blockedTill time.Time
}

// Limiter enforces per-IP and per-Device-ID token-bucket rate limits and exponential backoff,
// optionally synchronizing failure windows across pods via Redis.
type Limiter struct {
	mu          sync.Mutex
	entries     map[string]*bucket
	capacity    float64
	refillPerS  float64
	baseBackoff time.Duration
	maxBackoff  time.Duration
	nowFn       func() time.Time
	redis       *storage.RedisClient
}

func (l *Limiter) WithRedis(r *storage.RedisClient) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.redis = r
}

func NewLimiter(capacity, refillPerSec float64, baseBackoff, maxBackoff time.Duration) *Limiter {
	return &Limiter{
		entries:     make(map[string]*bucket),
		capacity:    capacity,
		refillPerS:  refillPerSec,
		baseBackoff: baseBackoff,
		maxBackoff:  maxBackoff,
		nowFn:       time.Now,
	}
}

func (l *Limiter) WithClock(fn func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nowFn = fn
}

// Allow checks whether a request for the given key (e.g. "ip:1.2.3.4" or "dev:123456789") is permitted.
// Returns (allowed, retryAfter).
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.nowFn()
	b, ok := l.entries[key]
	if !ok {
		b = &bucket{tokens: l.capacity, lastRefill: now}
		l.entries[key] = b
	}

	if now.Before(b.blockedTill) {
		return false, b.blockedTill.Sub(now)
	}

	elapsed := now.Sub(b.lastRefill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.refillPerS
		if b.tokens > l.capacity {
			b.tokens = l.capacity
		}
		b.lastRefill = now
	}

	if b.tokens < 1.0 {
		need := (1.0 - b.tokens) / l.refillPerS
		return false, time.Duration(need * float64(time.Second))
	}

	b.tokens -= 1.0
	return true, 0
}

// RecordFailure applies exponential backoff after repeated authentication/PIN failures.
func (l *Limiter) RecordFailure(key string) time.Duration {
	l.mu.Lock()
	redis := l.redis

	now := l.nowFn()
	b, ok := l.entries[key]
	if !ok {
		b = &bucket{tokens: l.capacity, lastRefill: now}
		l.entries[key] = b
	}

	b.failures++
	if redis != nil {
		if n, err := redis.IncrWithTTL("aegis:fail:"+key, l.maxBackoff); err == nil && uint32(n) > b.failures {
			b.failures = uint32(n)
		}
	}
	if b.failures < 3 {
		l.mu.Unlock()
		return 0
	}
	shift := b.failures - 3
	if shift > 10 {
		shift = 10
	}
	backoff := l.baseBackoff * time.Duration(1<<shift)
	if backoff > l.maxBackoff {
		backoff = l.maxBackoff
	}
	b.blockedTill = now.Add(backoff)
	l.mu.Unlock()
	return backoff
}

// ResetFailures clears the exponential backoff state after a verified success.
func (l *Limiter) ResetFailures(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.entries[key]; ok {
		b.failures = 0
		b.blockedTill = time.Time{}
	}
}

// Prune removes stale entries older than ttl to keep server memory bounded.
func (l *Limiter) Prune(ttl time.Duration) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.nowFn()
	removed := 0
	for k, b := range l.entries {
		if now.Sub(b.lastRefill) > ttl && now.After(b.blockedTill) {
			delete(l.entries, k)
			removed++
		}
	}
	return removed
}

func IPKey(ip string) string       { return fmt.Sprintf("ip:%s", ip) }
func DeviceKey(id uint32) string { return fmt.Sprintf("dev:%09d", id) }
