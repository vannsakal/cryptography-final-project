package web

import (
	"sync"
	"time"
)

// rateLimiter is a deliberately small in-memory, fixed-window limiter.
//
// It is demo-grade by design: counters live in this process only, reset on
// restart, and are not shared between machines. That is enough to slow down
// password/PIN guessing and accidental request floods on a single-machine
// university prototype. It is NOT a defence against a distributed attacker.
type rateLimiter struct {
	mu        sync.Mutex
	buckets   map[string]*rateBucket
	lastSweep time.Time
}

type rateBucket struct {
	count int
	reset time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{
		buckets:   make(map[string]*rateBucket),
		lastSweep: time.Now(),
	}
}

// allow reports whether one more event is permitted for key. limit events are
// allowed per window; the window starts with the first observed event.
func (rl *rateLimiter) allow(key string, limit int, window time.Duration) bool {
	now := time.Now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	// Opportunistically remove expired buckets so the map cannot grow
	// without bound when many different clients (or spoofed addresses) are
	// seen. This runs at most once per minute.
	if now.Sub(rl.lastSweep) >= time.Minute {
		for k, b := range rl.buckets {
			if now.After(b.reset) {
				delete(rl.buckets, k)
			}
		}
		rl.lastSweep = now
	}

	b, ok := rl.buckets[key]
	if !ok || now.After(b.reset) {
		rl.buckets[key] = &rateBucket{count: 1, reset: now.Add(window)}
		return true
	}
	if b.count >= limit {
		return false
	}
	b.count++
	return true
}
