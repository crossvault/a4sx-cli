package localapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRouterRejectedDetection(t *testing.T) {
	if !RouterRejected([]byte(`{"error":{"message":"router: caller token not accepted (expired)"}}`)) {
		t.Error("expected RouterRejected=true for nested error.message")
	}
	if !RouterRejected([]byte(`{"error":"router: caller token not accepted (cached)"}`)) {
		t.Error("expected RouterRejected=true for string error")
	}
	if RouterRejected([]byte(`{"error":{"message":"invalid x-api-key"}}`)) {
		t.Error("expected RouterRejected=false for upstream provider 401")
	}
	if RouterRejected([]byte(`not json`)) {
		t.Error("expected RouterRejected=false for non-JSON")
	}
}

func TestWaitText(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{0, "1 s"},
		{1500 * time.Millisecond, "2 s"},
		{30 * time.Second, "30 s"},
		{119 * time.Second, "119 s"},
		{120 * time.Second, "2 min"},
		{121 * time.Second, "3 min"},
		{900 * time.Second, "15 min"},
	}
	for _, tc := range cases {
		if got := WaitText(tc.d); got != tc.want {
			t.Errorf("WaitText(%v)=%q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestKeyManager401RenewRetryAndSingleFlight(t *testing.T) {
	const (
		tok1 = "router-tok-gen0-0123456789abcdef"
		tok2 = "router-tok-gen1-fedcba9876543210"
	)
	const nConcurrent = 6
	var renewCalls, tok1Hits atomic.Int32
	allHit401 := make(chan struct{})
	var closeAllHit401 sync.Once
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Fleet-Token") == tok1 {
			if tok1Hits.Add(1) >= nConcurrent {
				closeAllHit401.Do(func() { close(allHit401) })
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"router: caller token not accepted (expired)"}}`))
			return
		}
		if r.Header.Get("X-Fleet-Token") != tok2 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"renewed":true}`))
	})

	p, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: tok1,
		Kind:        "fleet",
		FleetToken:  true,
		FleetHosts:  []string{OriginOf(up.URL)},
		Renew: func() (string, time.Time, error) {
			renewCalls.Add(1)
			select {
			case <-allHit401:
			case <-time.After(5 * time.Second):
			}
			return tok2, time.Now().Add(4 * time.Hour), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	// Fire 6 concurrent requests that all hit 401 with tok1; single-flight should mint only ONCE.
	var wg sync.WaitGroup
	errs := make(chan string, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{"n":1}`))
			req.Header.Set("Authorization", "Bearer "+p.Secret())
			resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
			if err != nil {
				errs <- err.Error()
				return
			}
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), `"renewed":true`) {
				errs <- "unexpected: " + resp.Status + " " + string(b)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Errorf("concurrent request failed: %s", e)
	}
	if hits := tok1Hits.Load(); hits != nConcurrent {
		t.Fatalf("tok1Hits=%d, want %d (all concurrent requests must overlap on 401 before renew completes)", hits, nConcurrent)
	}
	if n := renewCalls.Load(); n != 1 {
		t.Fatalf("renewCalls=%d, want 1 (single-flight)", n)
	}
}

func TestUpstreamProvider401NotRenewed(t *testing.T) {
	var renewCalls atomic.Int32
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"type":"authentication_error","message":"invalid x-api-key"}}`))
	})

	p, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: "router-tok-gen0-0123456789abcdef",
		Kind:        "fleet",
		FleetToken:  true,
		FleetHosts:  []string{OriginOf(up.URL)},
		Renew: func() (string, time.Time, error) {
			renewCalls.Add(1)
			return "router-tok-gen1-fedcba9876543210", time.Now().Add(time.Hour), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+p.Secret())
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d, want 401", resp.StatusCode)
	}
	if !strings.Contains(string(b), "invalid x-api-key") {
		t.Fatalf("expected raw upstream 401 passthrough, got %q", string(b))
	}
	if renewCalls.Load() != 0 {
		t.Fatalf("renewCalls=%d, want 0 for non-router 401", renewCalls.Load())
	}
}

func TestRenewRefusedAndNewKeyNotTaken(t *testing.T) {
	t.Run("refused_final_with_hint", func(t *testing.T) {
		up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"router: caller token not accepted"}}`))
		})
		p, err := Start(Config{
			Upstream:    up.URL,
			UpstreamKey: "router-tok-0123456789abcdef",
			Kind:        "fleet",
			FleetToken:  true,
			FleetHosts:  []string{OriginOf(up.URL)},
			FailHint:    "Use --local-login.",
			Renew: func() (string, time.Time, error) {
				return "", time.Time{}, &RouterKeyRefused{
					Text:  "this cell's key was revoked.",
					Code:  "cell_revoked",
					Final: true,
					Hint:  true,
				}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()

		req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+p.Secret())
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		var env struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(b, &env)
		want := "a4sx reasoning-proxy: this cell's key was revoked. Use --local-login."
		if env.Error.Message != want {
			t.Fatalf("message=%q, want %q", env.Error.Message, want)
		}
		// Final refusal disables proactive schedule.
		if _, ok := p.Keys().Due(); ok {
			t.Fatal("expected Due()=false after final refusal")
		}
	})

	t.Run("new_key_also_rejected", func(t *testing.T) {
		up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"router: caller token not accepted"}}`))
		})
		p, err := Start(Config{
			Upstream:    up.URL,
			UpstreamKey: "router-tok-old-0123456789abcdef",
			Kind:        "fleet",
			FleetToken:  true,
			FleetHosts:  []string{OriginOf(up.URL)},
			FailHint:    "Use --local-login.",
			Renew: func() (string, time.Time, error) {
				return "router-tok-new-fedcba9876543210", time.Now().Add(time.Hour), nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()

		req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+p.Secret())
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.Contains(string(b), "the proxy got a new key for this session just now") || !strings.Contains(string(b), "Use --local-login.") {
			t.Fatalf("unexpected body: %s", string(b))
		}
	})
}

func TestKeyManagerProactiveDueAndBackoff(t *testing.T) {
	base := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	now := base
	var logs []string
	var mu sync.Mutex

	var failOnce atomic.Bool
	failOnce.Store(true)

	km := NewKeyManager(
		func(k string) []Header { return OutAuth("fleet", k, true) },
		OutAuth("fleet", "initial-key-0123456789abcdef", true),
		func() (string, time.Time, error) {
			if failOnce.Swap(false) {
				return "", time.Time{}, &RouterKeyUnavailable{Code: "http_503"}
			}
			return "renewed-key-fedcba9876543210", now.Add(10 * time.Hour), nil
		},
		base.Add(10*time.Hour),
		func(s string) {
			mu.Lock()
			logs = append(logs, s)
			mu.Unlock()
		},
	)
	km.nowFn = func() time.Time { return now }
	km.issued = base
	km.expires = base.Add(10 * time.Hour)

	// 80% of 10h = 8h, exp - 1h = 9h -> min is 8h.
	due, ok := km.Due()
	if !ok || !due.Equal(base.Add(8*time.Hour)) {
		t.Fatalf("Due()=%v,%v want %v", due, ok, base.Add(8*time.Hour))
	}

	// First renewal fails -> 30s backoff.
	if km.Renew(0, false) {
		t.Fatal("expected first Renew to fail")
	}
	text, hint, hasExplain := km.Explain()
	if !hasExplain || !hint || !strings.Contains(text, "30 s") {
		t.Fatalf("Explain()=%q,%v,%v", text, hint, hasExplain)
	}

	// Within backoff window, Renew returns false immediately.
	now = now.Add(10 * time.Second)
	if km.Renew(0, false) {
		t.Fatal("expected Renew within backoff to return false")
	}

	// Past backoff, Renew succeeds and advances generation.
	now = now.Add(25 * time.Second)
	if !km.Renew(0, false) {
		t.Fatal("expected Renew past backoff to succeed")
	}
	gen, auth := km.Current()
	if gen != 1 || len(auth) != 2 || auth[0].Value != "renewed-key-fedcba9876543210" {
		t.Fatalf("Current()=(%d, %+v)", gen, auth)
	}

	// Verify logs never contain any key value.
	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if strings.Contains(joined, "initial-key") || strings.Contains(joined, "renewed-key") {
		t.Fatalf("key leaked in KeyManager logs: %s", joined)
	}
}

func TestKeyManagerRunAheadProactiveRenewal(t *testing.T) {
	renewed := make(chan struct{}, 1)
	km := NewKeyManager(
		func(k string) []Header { return OutAuth("fleet", k, true) },
		OutAuth("fleet", "initial-key-0123456789abcdef", true),
		func() (string, time.Time, error) {
			select {
			case renewed <- struct{}{}:
			default:
			}
			return "ahead-key-0123456789abcdef", time.Now().Add(time.Hour), nil
		},
		time.Now().Add(40*time.Millisecond),
		nil,
	)
	km.minGap = 10 * time.Millisecond
	km.early = 20 * time.Millisecond
	km.maxWake = 50 * time.Millisecond

	done := make(chan struct{})
	go func() {
		km.RunAhead()
		close(done)
	}()

	select {
	case <-renewed:
	case <-time.After(3 * time.Second):
		km.Stop()
		t.Fatal("timed out waiting for proactive RunAhead renewal")
	}
	km.Stop()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunAhead did not stop cleanly")
	}
	if gen, _ := km.Current(); gen < 1 {
		t.Fatalf("expected gen >= 1 after proactive renewal, got %d", gen)
	}
}

func TestKeyManagerRunAheadRecoversPanic(t *testing.T) {
	var calls atomic.Int32
	var mu sync.Mutex
	var logs []string
	panicked := make(chan struct{}, 1)

	km := NewKeyManager(
		func(k string) []Header { return OutAuth("fleet", k, true) },
		OutAuth("fleet", "initial-key-0123456789abcdef", true),
		func() (string, time.Time, error) {
			if calls.Add(1) == 1 {
				panic("boom in renew")
			}
			return "recovered-key-0123456789abcdef", time.Now().Add(time.Hour), nil
		},
		time.Now().Add(20*time.Millisecond),
		func(s string) {
			mu.Lock()
			logs = append(logs, s)
			mu.Unlock()
			if strings.Contains(s, "renewal thread error (panic)") {
				select {
				case panicked <- struct{}{}:
				default:
				}
			}
		},
	)
	km.minGap = 5 * time.Millisecond
	km.early = 10 * time.Millisecond
	km.backoffMin = 10 * time.Millisecond
	km.maxWake = 20 * time.Millisecond

	done := make(chan struct{})
	go func() {
		km.RunAhead()
		close(done)
	}()

	select {
	case <-panicked:
	case <-time.After(2 * time.Second):
		km.Stop()
		t.Fatal("timed out waiting for RunAhead panic recovery log")
	}
	km.Stop()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunAhead did not stop cleanly after panic recovery")
	}
}
