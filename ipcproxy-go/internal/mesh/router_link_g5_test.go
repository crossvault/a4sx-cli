package mesh

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRegistryClientRetryAfterParity(t *testing.T) {
	futureDate := time.Now().UTC().Add(45 * time.Second).Format(http.TimeFormat)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/date":
			w.Header().Set("Retry-After", futureDate)
			w.WriteHeader(503)
		case "/frac":
			w.Header().Set("Retry-After", "1.5")
			w.WriteHeader(429)
		case "/zero":
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(503)
		case "/overflow":
			w.Header().Set("Retry-After", "99999999999999999999")
			w.WriteHeader(429)
		case "/garbage":
			w.Header().Set("Retry-After", "not-a-date")
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()

	rc, err := NewRegistryClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// HTTP-date Retry-After should parse instead of collapsing to 0.
	res := rc.Do(ctx, RequestOpts{Method: "GET", Path: "/date"})
	if res.Status != 503 || res.RetryAfter < 30*time.Second || res.RetryAfter > 60*time.Second {
		t.Fatalf("expected HTTP-date Retry-After ~45s, got %+v", res)
	}

	// Fractional seconds should parse as 1.5s.
	res = rc.Do(ctx, RequestOpts{Method: "GET", Path: "/frac"})
	if res.Status != 429 || res.RetryAfter != 1500*time.Millisecond {
		t.Fatalf("expected fractional Retry-After 1.5s, got %+v", res)
	}

	// Zero should clamp to 1s.
	res = rc.Do(ctx, RequestOpts{Method: "GET", Path: "/zero"})
	if res.Status != 503 || res.RetryAfter != time.Second {
		t.Fatalf("expected zero Retry-After clamped to 1s, got %+v", res)
	}

	// Huge/overflow integer should cap to 300s.
	res = rc.Do(ctx, RequestOpts{Method: "GET", Path: "/overflow"})
	if res.Status != 429 || res.RetryAfter != 300*time.Second {
		t.Fatalf("expected overflow Retry-After capped to 300s, got %+v", res)
	}

	// Invalid Retry-After should remain 0.
	res = rc.Do(ctx, RequestOpts{Method: "GET", Path: "/garbage"})
	if res.Status != 503 || res.RetryAfter != 0 {
		t.Fatalf("expected invalid Retry-After 0, got %+v", res)
	}
}

func TestRelayRefusalChunkedAndEOF(t *testing.T) {
	t.Run("chunked", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			_, _ = c2.Write([]byte("1c\r\n{\"error\":{\"code\":\"rate_limit\r\n"))
			_, _ = c2.Write([]byte("23\r\ned\",\"details\":{\"retry_after_s\":7}}}\r\n0\r\n\r\n"))
			_ = c2.Close()
		}()
		hdrs := map[string]string{
			"content-type":      "application/json",
			"transfer-encoding": "chunked",
		}
		re := relayRefusal(c1, 429, hdrs, nil)
		if !re.Envelope || re.Code != "rate_limited" {
			t.Fatalf("expected chunked error code rate_limited, got %+v", re)
		}
		if got, ok := RetryAfterSeconds(re.Details["retry_after_s"], time.Now()); !ok || got != 7 {
			t.Fatalf("expected retry_after_s=7, got %v (details=%+v)", got, re.Details)
		}
	})

	t.Run("eof_without_content_length", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			_, _ = c2.Write([]byte(`{"error":{"code":"warming","details":{"retry_after_s":15}}}`))
			_ = c2.Close()
		}()
		hdrs := map[string]string{"content-type": "application/json"}
		re := relayRefusal(c1, 503, hdrs, nil)
		if !re.Envelope || re.Code != "warming" {
			t.Fatalf("expected EOF error code warming, got %+v", re)
		}
		if re.RetryAfter != 15*time.Second {
			t.Fatalf("expected RetryAfter=15s, got %v", re.RetryAfter)
		}
	})
}

func TestDialRelayWSClockOffsetReportsPopInvalid(t *testing.T) {
	id, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	rc, err := NewRegistryClient("https://registry.example", "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0).UTC()
	rc.SetClockOffset(300)
	skew := int64(300)

	m := &Mode{
		Host:         &stubHost{},
		Reg:          rc,
		Ident:        id,
		MeshID:       "msh_test",
		IID:          "ins_test1",
		token:        "tok-1",
		clockSkewS:   &skew,
		clockOffsetS: 300,
		testNow:      func() time.Time { return now },
		lists: map[string]*RevocationList{
			"msh_test": {
				Aud:        "msh_test",
				Exp:        time.Now().Unix() + 3600,
				MeshStatus: "active",
				Claims:     map[string]any{"relay": map[string]any{"v": int64(1)}},
			},
		},
		testDialWS: func(_, _ string, _ map[string]string, _ time.Duration) (*WSConn, error) {
			return nil, &RelayError{
				Code:       "pop_invalid",
				Status:     401,
				ServerDate: now.Add(300 * time.Second),
			}
		},
	}

	if _, err := m.dialRelayWS("op=listen"); err == nil {
		t.Fatal("expected dialRelayWS to return pop_invalid error")
	}
	if m.authError != "pop_invalid" {
		t.Fatalf("expected authError=pop_invalid when clock offset already corrects skew, got %q", m.authError)
	}
}
