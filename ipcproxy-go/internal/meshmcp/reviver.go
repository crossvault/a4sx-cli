package meshmcp

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	DefaultReviveCooldown    = 10 * time.Second
	DefaultReviveTimeout     = 10 * time.Second
	DefaultMaxReviverEntries = 64
)

// ErrRevivePanic is returned by ProxyReviver when a revival callback panics.
var ErrRevivePanic = errors.New("revive_panic")

type reviveFlight struct {
	done chan struct{}
	err  error
}

// ProxyReviver coordinates bounded, single-flight, rate-limited ipc-proxy revival
// attempts keyed by cell identifier so concurrent MCP startup and tool calls never
// spawn duplicate proxies or spin-loop when a setup is broken.
type ProxyReviver struct {
	// ReviveProxy revives the ipc-proxy for target under ctx (injectable for tests).
	ReviveProxy func(ctx context.Context, target string) error
	// ShouldRevive optionally checks preconditions before acquiring a flight or cooldown slot.
	ShouldRevive func(target string) bool

	Cooldown   time.Duration
	Timeout    time.Duration
	MaxEntries int
	Now        func() time.Time

	mu       sync.Mutex
	inFlight map[string]*reviveFlight
	lastTry  map[string]time.Time
}

// NewProxyReviver returns a ProxyReviver with the given cooldown and revival callback.
func NewProxyReviver(cooldown time.Duration, revive func(ctx context.Context, target string) error) *ProxyReviver {
	if cooldown <= 0 {
		cooldown = DefaultReviveCooldown
	}
	return &ProxyReviver{
		ReviveProxy: revive,
		Cooldown:    cooldown,
		Timeout:     DefaultReviveTimeout,
		MaxEntries:  DefaultMaxReviverEntries,
		Now:         time.Now,
		inFlight:    map[string]*reviveFlight{},
		lastTry:     map[string]time.Time{},
	}
}

func (r *ProxyReviver) cooldown() time.Duration {
	if r != nil && r.Cooldown > 0 {
		return r.Cooldown
	}
	return DefaultReviveCooldown
}

func (r *ProxyReviver) timeout() time.Duration {
	if r != nil && r.Timeout > 0 {
		return r.Timeout
	}
	return DefaultReviveTimeout
}

func (r *ProxyReviver) maxEntries() int {
	if r != nil && r.MaxEntries > 0 {
		return r.MaxEntries
	}
	return DefaultMaxReviverEntries
}

func (r *ProxyReviver) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Revive runs ReviveProxy(ctx, target) at most once concurrently per target (single-flight)
// and at most once per Cooldown window. Concurrent callers for the same target coalesce onto
// the in-flight attempt and await its result (or ctx cancellation).
func (r *ProxyReviver) Revive(ctx context.Context, target string) (attempted bool, err error) {
	if r == nil || target == "" || r.ReviveProxy == nil {
		return false, nil
	}
	return r.ReviveFunc(ctx, target, func(rctx context.Context) error {
		return r.ReviveProxy(rctx, target)
	})
}

// ReviveFunc runs fn(rctx) under the same single-flight, bounded-timeout, and cooldown
// guarantees as Revive for the given target key.
func (r *ProxyReviver) ReviveFunc(ctx context.Context, target string, fn func(ctx context.Context) error) (attempted bool, err error) {
	if r == nil || target == "" || fn == nil {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if r.ShouldRevive != nil && !r.ShouldRevive(target) {
		return false, nil
	}

	r.mu.Lock()
	if r.inFlight == nil {
		r.inFlight = map[string]*reviveFlight{}
	}
	if r.lastTry == nil {
		r.lastTry = map[string]time.Time{}
	}
	if fl, ok := r.inFlight[target]; ok {
		r.mu.Unlock()
		select {
		case <-fl.done:
			return true, fl.err
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	now := r.now()
	cd := r.cooldown()
	if last, ok := r.lastTry[target]; ok && now.Sub(last) < cd {
		r.mu.Unlock()
		return false, nil
	}
	maxEnt := r.maxEntries()
	if len(r.lastTry) >= maxEnt {
		for k, t := range r.lastTry {
			if now.Sub(t) >= cd {
				delete(r.lastTry, k)
			}
		}
		for len(r.lastTry) >= maxEnt {
			var oldestK string
			var oldestT time.Time
			for k, t := range r.lastTry {
				if oldestK == "" || t.Before(oldestT) {
					oldestK, oldestT = k, t
				}
			}
			delete(r.lastTry, oldestK)
		}
	}
	fl := &reviveFlight{done: make(chan struct{})}
	r.inFlight[target] = fl
	r.lastTry[target] = now
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		delete(r.inFlight, target)
		close(fl.done)
		r.mu.Unlock()
	}()

	rctx, cancel := context.WithTimeout(ctx, r.timeout())
	defer cancel()
	fl.err = runReviveSafe(rctx, fn)
	return true, fl.err
}

func runReviveSafe(ctx context.Context, fn func(context.Context) error) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrRevivePanic
		}
	}()
	return fn(ctx)
}

// TrackedEntries returns the current number of cooldown entries tracked by r.
func (r *ProxyReviver) TrackedEntries() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lastTry)
}
