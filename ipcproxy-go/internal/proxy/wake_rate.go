package proxy

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// AutoWakeMaxPerHourEnv configures an optional per-cell hourly auto-wake ceiling across Codex,
	// Grok, OpenCode, and Cursor wake drivers. Default is 0 (disabled; per-pair WakeBrake handles
	// loop slowing without blocking busy multi-partner cells). Set a positive integer to opt in.
	AutoWakeMaxPerHourEnv = "A4SX_AUTO_WAKE_MAX_PER_HOUR"

	// DefaultAutoWakeMaxPerHour is 0 (opt-in only) so busy cells (e.g. 5 partners, 200 msgs/hr)
	// and slowed 10-minute wake-ups are never blocked by a cell-wide hourly cap.
	DefaultAutoWakeMaxPerHour = 0
)

func autoWakeMaxPerHourFromEnv(getenv func(string) string) int {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := strings.TrimSpace(getenv(AutoWakeMaxPerHourEnv))
	if raw == "" {
		return DefaultAutoWakeMaxPerHour
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return DefaultAutoWakeMaxPerHour
	}
	return n
}

// wakeRateLimiter enforces a per-cell sliding 1-hour wake-up ceiling.
// A limit of 0 disables the ceiling (unlimited).
type wakeRateLimiter struct {
	mu         sync.Mutex
	maxPerHour int
	now        func() time.Time
	times      []time.Time
}

func newWakeRateLimiter(maxPerHour int) *wakeRateLimiter {
	if maxPerHour < 0 {
		maxPerHour = autoWakeMaxPerHourFromEnv(os.Getenv)
	}
	return &wakeRateLimiter{
		maxPerHour: maxPerHour,
		now:        time.Now,
	}
}

// allow reports whether another wake is allowed within the current sliding hour and records it.
func (l *wakeRateLimiter) allow() bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.maxPerHour <= 0 {
		return true
	}
	nowFn := l.now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	cutoff := now.Add(-time.Hour)
	keep := 0
	for _, ts := range l.times {
		if ts.After(cutoff) {
			l.times[keep] = ts
			keep++
		}
	}
	l.times = l.times[:keep]
	if len(l.times) >= l.maxPerHour {
		return false
	}
	l.times = append(l.times, now)
	return true
}

func (l *wakeRateLimiter) setNow(fn func() time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.now = fn
	l.mu.Unlock()
}
