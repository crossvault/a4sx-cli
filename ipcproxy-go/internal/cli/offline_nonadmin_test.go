package cli

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type timeoutNetErr struct{ msg string }

func (e timeoutNetErr) Error() string   { return e.msg }
func (e timeoutNetErr) Timeout() bool   { return true }
func (e timeoutNetErr) Temporary() bool { return true }

type errReadCloser struct{ err error }

func (e errReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error             { return nil }

func TestCallOfflineScenariosAndCleanRecovery(t *testing.T) {
	origTransport := Transport
	t.Cleanup(func() { Transport = origTransport })

	t.Run("dns_not_found", func(t *testing.T) {
		Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "offline.example", IsNotFound: true}
		})
		res := Call(Request{Method: http.MethodGet, Base: "offline.example", Path: "/v1/me"})
		if res.Status != 0 {
			t.Fatalf("status = %d, want 0", res.Status)
		}
		code, msg := ServerError(res.Body)
		if code != "network_error" {
			t.Fatalf("code = %q, want network_error", code)
		}
		if !strings.HasPrefix(msg, "could not reach offline.example: ") {
			t.Fatalf("message = %q, want 'could not reach offline.example: ...'", msg)
		}
		if !strings.Contains(msg, "getaddrinfo failed") && !strings.Contains(msg, "Name or service not known") {
			t.Fatalf("expected DNS failure reason, got %q", msg)
		}
	})

	t.Run("dns_and_tls_and_body_timeout_map_to_timed_out", func(t *testing.T) {
		cases := []struct {
			name string
			rt   http.RoundTripper
		}{
			{
				name: "dns_timeout",
				rt: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, &net.DNSError{Err: "i/o timeout", Name: "slow.example", IsTimeout: true}
				}),
			},
			{
				name: "tls_handshake_timeout",
				rt: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, &url.Error{Op: "Get", URL: "https://slow.example/v1/me", Err: timeoutNetErr{msg: "net/http: TLS handshake timeout"}}
				}),
			},
			{
				name: "unwrapped_mid_body_deadline",
				rt: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       errReadCloser{err: context.DeadlineExceeded},
					}, nil
				}),
			},
			{
				name: "unwrapped_mid_body_net_timeout",
				rt: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       errReadCloser{err: timeoutNetErr{msg: "read tcp: i/o timeout"}},
					}, nil
				}),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				Transport = tc.rt
				res := Call(Request{Method: http.MethodGet, Base: "slow.example", Path: "/v1/me", Timeout: 2 * time.Second})
				if res.Status != 0 {
					t.Fatalf("status = %d, want 0", res.Status)
				}
				code, msg := ServerError(res.Body)
				if code != "network_error" || msg != "could not reach slow.example: <urlopen error timed out>" {
					t.Fatalf("got (%q, %q), want (network_error, 'could not reach slow.example: <urlopen error timed out>')", code, msg)
				}
			})
		}
	})

	t.Run("mid_body_eof_clean_message", func(t *testing.T) {
		Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       errReadCloser{err: io.ErrUnexpectedEOF},
			}, nil
		})
		res := Call(Request{Method: http.MethodGet, Base: "drop.example", Path: "/v1/me"})
		code, msg := ServerError(res.Body)
		if res.Status != 0 || code != "network_error" || msg != "could not reach drop.example: "+HTTPRemoteClosedText {
			t.Fatalf("got status=%d (%q, %q)", res.Status, code, msg)
		}
	})

	t.Run("tcp_connect_refused_dead_port", func(t *testing.T) {
		Transport = origTransport
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		res := Call(Request{Method: http.MethodGet, Base: addr, Path: "/v1/me", Timeout: 3 * time.Second})
		if res.Status != 0 {
			t.Fatalf("status = %d, want 0", res.Status)
		}
		code, msg := ServerError(res.Body)
		if code != "network_error" || !strings.HasPrefix(msg, "could not reach "+addr+": ") {
			t.Fatalf("got (%q, %q)", code, msg)
		}
	})

	t.Run("captive_portal_503_retry_after_and_recovery", func(t *testing.T) {
		Transport = origTransport
		var mode atomic.Int32 // 0 = captive HTML 200, 1 = 503 Retry-After, 2 = 200 JSON recovered
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			switch mode.Load() {
			case 0:
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "<html><body>WiFi Captive Portal Login</body></html>")
			case 1:
				w.Header().Set("Content-Type", "text/html")
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "<html>Service Unavailable</html>")
			default:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"ok": true, "user": "alice"}`)
			}
		}))
		defer srv.Close()
		u, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatal(err)
		}

		// Captive portal HTTP 200 HTML -> rejected with status 0 and HTTPNotServerText (never trusted as JSON).
		mode.Store(0)
		res := Call(Request{Method: http.MethodGet, Base: u.Host, Path: "/v1/me", Timeout: 5 * time.Second})
		code, msg := ServerError(res.Body)
		if res.Status != 0 || code != "server_error" || msg != HTTPNotServerText {
			t.Fatalf("captive portal: got status=%d code=%q msg=%q, want (0, server_error, %q)", res.Status, code, msg, HTTPNotServerText)
		}
		if hits.Load() != 1 {
			t.Fatalf("captive portal: expected 1 request, got %d", hits.Load())
		}

		// HTTP 503 with Retry-After -> returns once without spinning, preserves Retry-After header.
		hits.Store(0)
		mode.Store(1)
		res = Call(Request{Method: http.MethodGet, Base: u.Host, Path: "/v1/me", Timeout: 5 * time.Second})
		if res.Status != http.StatusServiceUnavailable {
			t.Fatalf("503: status=%d, want 503", res.Status)
		}
		if got := res.Headers.Get("Retry-After"); got != "120" {
			t.Fatalf("503: Retry-After=%q, want 120", got)
		}
		if hits.Load() != 1 {
			t.Fatalf("503: expected 1 request (no tight retry spin), got %d", hits.Load())
		}

		// Recovery once connectivity returns -> 200 JSON parsed cleanly.
		hits.Store(0)
		mode.Store(2)
		res = Call(Request{Method: http.MethodGet, Base: u.Host, Path: "/v1/me", Timeout: 5 * time.Second})
		if res.Status != http.StatusOK {
			t.Fatalf("recovery: status=%d, want 200", res.Status)
		}
		okVal, exists := Get(res.Body, "ok")
		if !exists || okVal != true || GetStr(res.Body, "user") != "alice" {
			t.Fatalf("recovery: unexpected body %#v", res.Body)
		}
	})

	t.Run("net_reason_fallback_never_panics_on_unknown_error", func(t *testing.T) {
		got := netReason(errors.New("custom transport failure"))
		if got != "<urlopen error custom transport failure>" {
			t.Fatalf("netReason = %q", got)
		}
	})
}

func TestNonAdminUserPathsStayUnderProfileAndLocalAppData(t *testing.T) {
	if !Win() {
		t.Skip("Windows path semantics")
	}
	root := t.TempDir()
	fakeProfile := filepath.Join(root, "Users", "nonadmin")
	fakeLocal := filepath.Join(fakeProfile, "AppData", "Local")
	t.Setenv("USERPROFILE", fakeProfile)
	t.Setenv("LOCALAPPDATA", fakeLocal)
	t.Setenv("XDG_STATE_HOME", "")

	check := func(name, got, wantPrefix string) {
		t.Helper()
		low := strings.ToLower(got)
		if strings.Contains(low, "program files") || strings.Contains(low, "programdata") {
			t.Fatalf("%s resolved to system path %q", name, got)
		}
		if !strings.HasPrefix(low, strings.ToLower(wantPrefix)) {
			t.Fatalf("%s = %q, want prefix %q", name, got, wantPrefix)
		}
	}

	check("Home", Home(), fakeProfile)
	check("StateHome", StateHome(), fakeLocal)
	check("StateA4sx", StateA4sx(), fakeLocal)
	cfgNew, cfgOld := CfgDirs()
	check("CfgDirs[0]", cfgNew, fakeProfile)
	check("CfgDirs[1]", cfgOld, fakeProfile)
	check("SessionFile", SessionFile(), fakeProfile)
	check("LibFile", LibFile(), fakeProfile)
}
