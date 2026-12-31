package localapi

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	RenewFraction   = 0.8
	RenewEarly      = 3600 * time.Second
	RenewMinGap     = 120 * time.Second
	RenewBackoffMin = 30 * time.Second
	RenewBackoffMax = 900 * time.Second
	RenewMaxLife    = 30 * 24 * time.Hour
)

var (
	refusedCodeRE = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	unavailCodeRE = regexp.MustCompile(`^[A-Za-z0-9_ ]{1,64}$`)
)

func validRouterKey(tok string) bool {
	if len(tok) < 16 || len(tok) > 4096 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < 0x21 || tok[i] > 0x7e {
			return false
		}
	}
	return true
}
func safeCode(s, fallback string, re *regexp.Regexp) string {
	if re.MatchString(s) {
		return s
	}
	return fallback
}

type RouterKeyRefused struct {
	Text, Code  string
	Final, Hint bool
}

func (e *RouterKeyRefused) Error() string { return e.Text }

type RouterKeyUnavailable struct{ Code, Text string }

func (e *RouterKeyUnavailable) Error() string { return safeCode(e.Code, "unavailable", unavailCodeRE) }

type RenewFunc func() (key string, expiresAt time.Time, err error)

func RouterRejected(raw []byte) bool {
	return strings.HasPrefix(extractErrorMessage(raw), RouterRejectedPrefix)
}
func WaitText(d time.Duration) string {
	secs := max(1, int(math.Floor(d.Seconds()+0.999)))
	if secs < 120 {
		return fmt.Sprintf("%d s", secs)
	}
	return fmt.Sprintf("%d min", (secs+59)/60)
}

type renewWhy struct {
	kind, text string
	hint       bool
}
type KeyManager struct {
	makeAuth                                       func(string) []Header
	renewFn                                        RenewFunc
	logFn                                          func(string)
	nowFn                                          func() time.Time
	minGap, backoffMin, backoffMax, early, maxWake time.Duration
	mu, renewMu                                    sync.Mutex
	stopCh, wakeCh                                 chan struct{}
	stopOne                                        sync.Once
	gen                                            int
	auth                                           []Header
	issued, expires, nextTry                       time.Time
	ahead, needed                                  bool
	why                                            *renewWhy
	backoff                                        time.Duration
}

func NewKeyManager(makeAuth func(string) []Header, initialAuth []Header, renew RenewFunc, expiresAt time.Time, logFn func(string)) *KeyManager {
	now := time.Now()
	km := &KeyManager{
		makeAuth: makeAuth, renewFn: renew, logFn: logFn, nowFn: time.Now,
		minGap: RenewMinGap, backoffMin: RenewBackoffMin, backoffMax: RenewBackoffMax,
		early: RenewEarly, maxWake: 600 * time.Second,
		stopCh: make(chan struct{}), wakeCh: make(chan struct{}, 1),
		auth: slices.Clone(initialAuth), issued: now,
	}
	if !expiresAt.IsZero() {
		if capExp := now.Add(RenewMaxLife); expiresAt.After(capExp) {
			expiresAt = capExp
		}
		km.expires, km.ahead = expiresAt, true
	}
	return km
}
func (km *KeyManager) wake() {
	select {
	case km.wakeCh <- struct{}{}:
	default:
	}
}
func (km *KeyManager) note(msg string) {
	if km.logFn != nil {
		km.logFn(msg)
	}
}
func (km *KeyManager) Current() (int, []Header) {
	km.mu.Lock()
	defer km.mu.Unlock()
	return km.gen, slices.Clone(km.auth)
}
func (km *KeyManager) Explain() (string, bool, bool) {
	km.mu.Lock()
	wait, why := km.nextTry.Sub(km.nowFn()), km.why
	km.mu.Unlock()
	if why == nil {
		if wait <= 0 {
			return "", false, false
		}
		return strings.ReplaceAll(TextRenewNotTaken, "{wait}", WaitText(wait)), true, true
	}
	text := why.text
	if why.kind == "unavailable" {
		text = strings.ReplaceAll(text, "{wait}", WaitText(wait))
	}
	return text, why.hint, true
}
func (km *KeyManager) Due() (time.Time, bool) {
	km.mu.Lock()
	defer km.mu.Unlock()
	if km.needed {
		return km.nextTry, true
	}
	if !km.ahead || km.expires.IsZero() {
		return time.Time{}, false
	}
	due := km.issued.Add(time.Duration(float64(max(0, km.expires.Sub(km.issued))) * RenewFraction))
	if earlyDue := km.expires.Add(-km.early); earlyDue.Before(due) {
		due = earlyDue
	}
	if minDue := km.issued.Add(km.minGap); minDue.After(due) {
		due = minDue
	}
	return due, true
}
func (km *KeyManager) failed(why *renewWhy, final bool) time.Duration {
	km.mu.Lock()
	defer km.mu.Unlock()
	b := min(max(km.backoff*2, km.backoffMin), km.backoffMax)
	km.backoff, km.nextTry = b, km.nowFn().Add(b)
	if why != nil {
		cp := *why
		km.why = &cp
	}
	if final {
		km.ahead = false
	}
	return b
}
func (km *KeyManager) Rejected(usedGen int) {
	km.mu.Lock()
	changed := km.gen == usedGen
	if changed {
		km.needed = true
	}
	km.mu.Unlock()
	if changed {
		km.wake()
	}
}
func (km *KeyManager) Renew(usedGen int, rejected bool) bool {
	if rejected {
		km.Rejected(usedGen)
	}
	km.renewMu.Lock()
	defer km.renewMu.Unlock()
	km.mu.Lock()
	alreadyNew, tooSoon := km.gen != usedGen, km.nowFn().Before(km.nextTry)
	km.mu.Unlock()
	if alreadyNew || tooSoon {
		return alreadyNew
	}
	tok, exp, err := km.renewFn()
	if err == nil && !validRouterKey(tok) {
		err = &RouterKeyUnavailable{Code: "malformed key"}
	}
	if err != nil {
		return km.recordFailure(err)
	}
	auth := km.makeAuth(tok)
	tok = ""
	now := km.nowFn()
	if !exp.IsZero() {
		if capExp := now.Add(RenewMaxLife); exp.After(capExp) {
			exp = capExp
		}
	}
	km.mu.Lock()
	oldExp := km.expires
	km.gen++
	km.auth = slices.Clone(auth)
	km.ahead = !exp.IsZero() && (oldExp.IsZero() || exp.After(oldExp.Add(time.Second)))
	km.issued, km.expires, km.why, km.needed, km.backoff, km.nextTry = now, exp, nil, false, 0, now.Add(km.minGap)
	km.mu.Unlock()
	km.wake()
	if !exp.IsZero() {
		km.note("renewed, valid until " + exp.UTC().Format(time.RFC3339))
	} else {
		km.note("renewed")
	}
	return true
}
func (km *KeyManager) recordFailure(err error) bool {
	var ref *RouterKeyRefused
	if errors.As(err, &ref) {
		wait := km.failed(&renewWhy{kind: "refused", text: ref.Text, hint: ref.Hint}, ref.Final)
		suffix := ""
		if ref.Final {
			km.mu.Lock()
			km.needed = false
			km.mu.Unlock()
			suffix = ", final"
		}
		km.note(fmt.Sprintf("renewal refused (%s%s), next try in %ds", safeCode(ref.Code, "refused", refusedCodeRE), suffix, int(wait.Seconds())))
		return false
	}
	var unav *RouterKeyUnavailable
	text, code := TextRenewUnavailable, "error"
	if errors.As(err, &unav) {
		if unav.Text != "" {
			text = unav.Text
		}
		code = unav.Error()
	}
	wait := km.failed(&renewWhy{kind: "unavailable", text: text, hint: true}, false)
	km.note(fmt.Sprintf("renewal failed (%s), next try in %ds", code, int(wait.Seconds())))
	return false
}
func (km *KeyManager) RunAhead() {
	for {
		due, ok := km.Due()
		if !ok {
			if !km.waitOrStop(-1) {
				return
			}
			continue
		}
		if wait := due.Sub(km.nowFn()); wait > 0 {
			if !km.waitOrStop(min(wait, km.maxWake)) {
				return
			}
			continue
		}
		if !km.renewAheadStep() {
			km.mu.Lock()
			sleep := max(time.Second, km.nextTry.Sub(km.nowFn()))
			km.mu.Unlock()
			if !km.waitOrStop(sleep) {
				return
			}
		}
	}
}
func (km *KeyManager) renewAheadStep() (ok bool) {
	defer func() {
		if recover() != nil {
			km.note("renewal thread error (panic)")
			km.failed(&renewWhy{kind: "unavailable", text: TextRenewUnavailable, hint: true}, false)
			ok = false
		}
	}()
	gen, _ := km.Current()
	return km.Renew(gen, false)
}
func (km *KeyManager) waitOrStop(d time.Duration) bool {
	var ch <-chan time.Time
	if d >= 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		ch = t.C
	}
	select {
	case <-km.stopCh:
		return false
	case <-km.wakeCh:
		return true
	case <-ch:
		return true
	}
}
func (km *KeyManager) Stop() { km.stopOne.Do(func() { close(km.stopCh) }) }
