package notify

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Event identifies a local-only cell lifecycle notification event.
// Message contents and secrets are never accepted or carried by this package.
type Event string

const (
	// EventNeedsAttention fires when a cell needs its person's attention.
	EventNeedsAttention Event = "needs_attention"
	// EventFinished fires when a cell finishes a turn.
	EventFinished Event = "finished"

	// DefaultCooldown is the per-cell minimum interval between desktop toasts.
	DefaultCooldown = 30 * time.Second

	maxCellNameRunes = 64
)

// Notification is a local-only, secret-free desktop toast payload.
type Notification struct {
	Cell  string
	Event Event
	Title string
	Body  string
}

// Sender delivers a sanitized local OS notification.
type Sender interface {
	Send(ctx context.Context, n Notification) error
}

// DispatcherOption configures a Dispatcher.
type DispatcherOption func(*Dispatcher)

// WithClock overrides the clock used for per-cell cooldown checks (for deterministic tests).
func WithClock(fn func() time.Time) DispatcherOption {
	return func(d *Dispatcher) {
		if fn != nil {
			d.now = fn
		}
	}
}

// WithCooldown overrides the per-cell cooldown interval.
func WithCooldown(cd time.Duration) DispatcherOption {
	return func(d *Dispatcher) {
		if cd < 0 {
			cd = 0
		}
		d.cooldown = cd
	}
}

// Dispatcher gates local OS notifications behind explicit user opt-in (notify_enabled in ui-prefs.json),
// per-cell cooldown rate-limiting, and zero-body privacy sanitization.
type Dispatcher struct {
	prefsDir string
	sender   Sender
	cooldown time.Duration
	now      func() time.Time

	mu       sync.Mutex
	lastSent map[string]time.Time
	inFlight map[string]bool
}

// NewDispatcher constructs a local-only notification Dispatcher reading opt-in state from prefsDir.
// If sender is nil, NewOSSender() is used.
func NewDispatcher(prefsDir string, sender Sender, opts ...DispatcherOption) *Dispatcher {
	if sender == nil {
		sender = NewOSSender()
	}
	d := &Dispatcher{
		prefsDir: prefsDir,
		sender:   sender,
		cooldown: DefaultCooldown,
		now:      func() time.Time { return time.Now().UTC() },
		lastSent: make(map[string]time.Time),
		inFlight: make(map[string]bool),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d
}

// Notify delivers a secret-free local desktop toast for (cellName, event) if and only if:
//  1. ui-prefs.json explicitly opts in ("notify_enabled": true);
//  2. cellName sanitizes to a non-empty label and event is recognized;
//  3. the cell is not within its per-cell cooldown window or already in flight.
//
// It returns (true, nil) when a toast was delivered, (false, nil) when suppressed,
// or (false, err) when the underlying Sender failed.
func (d *Dispatcher) Notify(ctx context.Context, cellName string, event Event) (bool, error) {
	if d == nil || d.sender == nil {
		return false, nil
	}
	if !Enabled(d.prefsDir) {
		return false, nil
	}
	safeCell := SanitizeCellName(cellName)
	if safeCell == "" {
		return false, nil
	}
	body, ok := formatBody(safeCell, event)
	if !ok {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	d.mu.Lock()
	now := d.now()
	if d.inFlight[safeCell] {
		d.mu.Unlock()
		return false, nil
	}
	if d.cooldown > 0 {
		if last, seen := d.lastSent[safeCell]; seen && now.Sub(last) < d.cooldown {
			d.mu.Unlock()
			return false, nil
		}
	}
	d.inFlight[safeCell] = true
	d.mu.Unlock()

	n := Notification{
		Cell:  safeCell,
		Event: event,
		Title: TitleApp,
		Body:  body,
	}
	err := d.sender.Send(ctx, n)

	d.mu.Lock()
	delete(d.inFlight, safeCell)
	if err == nil {
		d.lastSent[safeCell] = d.now()
	}
	d.mu.Unlock()

	if err != nil {
		return false, err
	}
	return true, nil
}

func formatBody(safeCell string, event Event) (string, bool) {
	switch event {
	case EventNeedsAttention:
		return fmt.Sprintf(BodyNeedsAttentionFmt, safeCell), true
	case EventFinished:
		return fmt.Sprintf(BodyFinishedFmt, safeCell), true
	default:
		return "", false
	}
}

var ansiEscapeRE = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)

// SanitizeCellName strips ANSI escapes, control/BiDi runes, collapses whitespace to single ASCII spaces,
// trims surrounding whitespace, and caps length to maxCellNameRunes so a cell label can never smuggle
// multi-line text or control sequences into a desktop toast.
func SanitizeCellName(raw string) string {
	cleaned := ansiEscapeRE.ReplaceAllString(raw, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	prevSpace := false
	for _, r := range cleaned {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r == ' ':
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			// Strip C0/C1 controls, DEL, and Unicode format/BiDi override runes.
			continue
		default:
			b.WriteRune(r)
			prevSpace = false
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return ""
	}
	runes := []rune(out)
	if len(runes) > maxCellNameRunes {
		out = strings.TrimSpace(string(runes[:maxCellNameRunes]))
	}
	return out
}
