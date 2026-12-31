package mesh

import (
	mrand "math/rand/v2"
	"strconv"
	"sync"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact"
)

// RegError is MeshMode._call's MeshError for one registry answer: the code, its message (str(e): the registry's
// error.message made printable and cut to 200 characters, else the code), the HTTP status (0: no answer) and the
// Retry-After it asked for.
type RegError struct {
	Code       string
	Msg        string
	Status     int
	RetryAfter time.Duration
	// Details is the answer's error.details (e.details), ServerDate its Date (e.server_date, zero: none), and RegForm
	// the registration proof's form a refusal answered (e.reg_form, §4.3a): "c1", "ts" or "" (not a registration).
	Details    map[string]any
	ServerDate time.Time
	RegForm    string
}

func (e *RegError) Error() string { return e.Code }

// regErrFrom builds the RegError of a non-2xx answer (MeshMode._call: `code = mesh_error_code(r) or
// ("unreachable" if st == 0 else f"http_{st}")`, `MeshError(code, msg or code)`).
func regErrFrom(res RequestResult) *RegError {
	code, det := errCodeFrom(res)
	if code == "" {
		if res.Status == 0 {
			code = "unreachable"
		} else {
			code = "http_" + strconv.Itoa(res.Status)
		}
	}
	msg := ""
	if em, ok := res.JSON["error"].(map[string]any); ok {
		if s, ok := em["message"].(string); ok {
			msg = printable(redact.Text(s), 200)
		}
	}
	if msg == "" {
		msg = code
	}
	return &RegError{Code: code, Msg: msg, Status: res.Status, RetryAfter: res.RetryAfter, Details: det,
		ServerDate: res.ServerDate}
}

// printable is mesh_printable(s, n): every character that isn't printable becomes a space, cut to n characters.
func printable(s string, n int) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if len(out) >= n {
			break
		}
		if !unicode.IsPrint(r) {
			r = ' '
		}
		out = append(out, r)
	}
	return string(out)
}

// errCodeMsg is `e.code, str(e)` of a bootstrap step's error: a registry answer's code and message, or a local
// code that is its own message (MeshError(code)).
func errCodeMsg(err error) (string, string) {
	if re, ok := err.(*RegError); ok {
		return re.Code, re.Msg
	}
	return err.Error(), err.Error()
}

// MeshUnreachableAfter is MESH_UNREACHABLE_AFTER: no answer this many times in a row closes the gate.
const MeshUnreachableAfter = 2

// mintGate ports MeshWarmGate for the member-token mint (MeshMode._mint_or_stop: "the mint waits for the shared
// gate, never 1/s"): a 503 warming (or one without the JSON envelope), a 502 or a 504 closes it for the answer's
// Retry-After (stretched by 1..1.5, kept within 1..300 s) or the next full-jitter step (random 0..min(30 s,
// 1 s * 2^(n-1))); MeshUnreachableAfter answers in a row with no answer at all close it on the unreachable curve
// (random 0..min(60 s, 1 s * 2^(n-1))). Any other refusal or a success opens it. The other registry loops keep
// their own pacing in this build.
type mintGate struct {
	mu                     sync.Mutex
	startS, maxS           float64
	ustartS, umaxS         float64
	fails, usteps, unreach int
	until, wuntil          time.Time
	openedAt               time.Time
	clock                  func() time.Time
	rand                   func(lo, hi float64) float64
}

func newMintGate(startS, maxS, ustartS, umaxS float64) *mintGate {
	return &mintGate{startS: startS, maxS: maxS, ustartS: ustartS, umaxS: umaxS, clock: time.Now,
		rand: func(lo, hi float64) float64 { return lo + mrand.Float64()*(hi-lo) }}
}

func (g *mintGate) closedLocked(now time.Time) bool {
	return g.fails > 0 || g.usteps > 0 || now.Before(g.wuntil)
}

// waiting is MeshWarmGate.waiting: true while no mint may go out.
func (g *mintGate) waiting() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock()
	return g.closedLocked(now) && now.Before(g.until)
}

// remaining is MeshWarmGate.remaining.
func (g *mintGate) remaining() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock()
	if !g.closedLocked(now) || !now.Before(g.until) {
		return 0
	}
	return g.until.Sub(now)
}

// recent is MeshWarmGate.recent: true while warming or within window of the warming gate reopening.
func (g *mintGate) recent(window time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock()
	if g.fails > 0 || now.Before(g.wuntil) {
		return true
	}
	return !g.openedAt.IsZero() && now.Sub(g.openedAt) < window
}

func fullJitter(rand func(lo, hi float64) float64, startS, maxS float64, step int) time.Duration {
	if step < 1 {
		step = 1
	}
	e := step - 1
	if e > 30 {
		e = 30
	}
	hi := startS * float64(uint64(1)<<uint(e))
	if hi > maxS {
		hi = maxS
	}
	return time.Duration(rand(0, hi) * float64(time.Second))
}

func retryAfterWait(rand func(lo, hi float64) float64, ra time.Duration) time.Duration {
	w := ra.Seconds() * rand(1.0, 1.5)
	if w < 1 {
		w = 1
	}
	if w > 300 {
		w = 300
	}
	return time.Duration(w * float64(time.Second))
}

// note is MeshWarmGate.note for one mint answer. True when it closed the gate (a warming or down answer).
func (g *mintGate) note(status int, code string, ra time.Duration, envelope bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.clock()
	switch {
	case (status == 503 && (code == "warming" || !envelope)) || status == 502 || status == 504:
		if g.fails == 0 && g.usteps > 0 {
			g.fails = g.usteps
		}
		if !(g.fails > 0 && now.Before(g.until)) {
			g.fails++
		}
		var wait time.Duration
		if ra > 0 {
			wait = retryAfterWait(g.rand, ra)
		} else {
			wait = fullJitter(g.rand, g.startS, g.maxS, g.fails)
		}
		if u := now.Add(wait); u.After(g.until) {
			g.until = u
		}
		g.wuntil = g.until
		g.unreach, g.usteps = 0, 0
		return true
	case status == 0:
		g.unreach++
		if g.fails > 0 && g.unreach >= MeshUnreachableAfter {
			g.usteps = max(g.usteps, g.fails)
			g.fails = 0
		}
		if g.unreach < MeshUnreachableAfter {
			return false
		}
		if !(g.usteps > 0 && now.Before(g.until)) {
			g.usteps++
		}
		if u := now.Add(fullJitter(g.rand, g.ustartS, g.umaxS, g.usteps)); u.After(g.until) {
			g.until = u
		}
		return false
	case (status >= 200 && status < 300) || (envelope && status != 503):
		if g.fails > 0 || !g.wuntil.IsZero() {
			g.openedAt = now
		}
		g.fails, g.usteps, g.unreach = 0, 0, 0
		g.until, g.wuntil = time.Time{}, time.Time{}
		return false
	default: // one call's own 503, or an answer without the envelope: no news, but an answer
		if g.usteps > 0 && g.fails == 0 && !g.wuntil.IsZero() {
			g.fails = g.usteps
		} else if g.usteps > 0 && g.fails == 0 {
			g.until = time.Time{}
		}
		g.unreach, g.usteps = 0, 0
		return false
	}
}
