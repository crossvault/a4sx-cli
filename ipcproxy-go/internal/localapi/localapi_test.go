package localapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestUpstream(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	srv := &httptest.Server{
		Listener: ln,
		Config:   &http.Server{Handler: h},
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestBindLoopbackAndExplicitPortFailClosed(t *testing.T) {
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	p1, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: "sk-ant-test-key-0123456789abcdef",
		Kind:        "anthropic",
	})
	if err != nil {
		t.Fatalf("Start ephemeral: %v", err)
	}
	defer p1.Close()

	if !strings.HasPrefix(p1.URL(), "http://127.0.0.1:") {
		t.Fatalf("expected 127.0.0.1 URL, got %q", p1.URL())
	}
	tcpAddr, ok := p1.Addr().(*net.TCPAddr)
	if !ok || !tcpAddr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("listener Addr=%v, want IPv4 127.0.0.1", p1.Addr())
	}
	if p1.Port() <= 0 {
		t.Fatalf("expected positive port, got %d", p1.Port())
	}

	// Explicit port already in use MUST fail closed (never fall back to :0 or widen bind).
	p2, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: "sk-ant-test-key-0123456789abcdef",
		Kind:        "anthropic",
		Port:        p1.Port(),
	})
	if err == nil {
		_ = p2.Close()
		t.Fatalf("expected Start to fail closed on occupied port %d", p1.Port())
	}

	// Explicit free port succeeds on exact requested port.
	freeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freePort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	p3, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: "sk-ant-test-key-0123456789abcdef",
		Kind:        "anthropic",
		Port:        freePort,
	})
	if err != nil {
		t.Fatalf("Start explicit port %d: %v", freePort, err)
	}
	defer p3.Close()
	if p3.Port() != freePort {
		t.Fatalf("got port %d, want %d", p3.Port(), freePort)
	}
}

func TestOriginHeaderRefused(t *testing.T) {
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream must never be called when Origin header is present")
		w.WriteHeader(http.StatusOK)
	})
	p, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: "sk-upstream-secret-0123456789abcdef",
		Kind:        "anthropic",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	cases := []struct {
		name   string
		method string
		path   string
		origin string
		auth   bool
	}{
		{"health_with_origin", http.MethodGet, "/_a4sx/health", "https://evil.example", false},
		{"hello_with_origin", http.MethodHead, "/api/hello", "http://localhost:3000", false},
		{"messages_with_origin", http.MethodPost, "/v1/messages", "https://evil.example", true},
		{"messages_with_empty_origin", http.MethodPost, "/v1/messages", "", true},
	}

	client := &http.Client{Timeout: 5 * time.Second}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, p.URL()+tc.path, strings.NewReader(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header["Origin"] = []string{tc.origin}
			if tc.auth {
				req.Header.Set("Authorization", "Bearer "+p.Secret())
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status=%d, want 403; body=%s", resp.StatusCode, string(body))
			}
			if tc.method != http.MethodHead && !strings.Contains(string(body), "origin forbidden") {
				t.Fatalf("expected 'origin forbidden' in 403 body, got %s", string(body))
			}
			if strings.Contains(string(body), p.Secret()) || strings.Contains(string(body), "sk-upstream-secret") {
				t.Fatalf("secret leaked in 403 response: %s", string(body))
			}
		})
	}

	// N1 parity (#3387): wrong Host + Origin -> 421 (Host checked before Origin).
	req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
	req.Host = "evil.example:80"
	req.Header.Set("Origin", "https://evil.example")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("wrong Host + Origin: status=%d, want 421", resp.StatusCode)
	}
}

func TestHostCheck421AndHealthHelloMinimal(t *testing.T) {
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	p, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: "sk-upstream-key-0123456789abcdef",
		Kind:        "anthropic",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := &http.Client{Timeout: 5 * time.Second}

	// Wrong Host -> 421.
	for _, badHost := range []string{"evil.example:80", "127.0.0.1:9999", "[::1]:8080", "localhost"} {
		req, _ := http.NewRequest(http.MethodGet, p.URL()+"/_a4sx/health", nil)
		req.Host = badHost
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("host %q: %v", badHost, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("host %q: status=%d, want 421", badHost, resp.StatusCode)
		}
	}

	// Valid Hosts: 127.0.0.1:<port>, localhost:<port>, and case-folded LOCALHOST:<port> on /_a4sx/health.
	for _, goodHost := range []string{
		fmt.Sprintf("127.0.0.1:%d", p.Port()),
		fmt.Sprintf("localhost:%d", p.Port()),
		fmt.Sprintf("LOCALHOST:%d", p.Port()),
	} {
		req, _ := http.NewRequest(http.MethodGet, p.URL()+"/_a4sx/health", nil)
		req.Host = goodHost
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("host %q: %v", goodHost, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("host %q: status=%d, want 200", goodHost, resp.StatusCode)
		}
		if string(body) != `{"ok":true}` {
			t.Fatalf("health body=%q, want %q", string(body), `{"ok":true}`)
		}
		// Must reveal nothing beyond "ok": no version, upstream URL, cell name, or secret.
		for k, vals := range resp.Header {
			low := strings.ToLower(k)
			if low == "server" || low == "x-powered-by" || strings.HasPrefix(low, "x-a4sx") || strings.HasPrefix(low, "x-fleet") {
				t.Fatalf("unexpected header %s=%v on health", k, vals)
			}
			for _, v := range vals {
				if strings.Contains(v, up.URL) || strings.Contains(v, p.Secret()) {
					t.Fatalf("sensitive value leaked in health header %s=%q", k, v)
				}
			}
		}
	}

	// IPv6 host:port in FleetHostOK must bracket the host.
	if !FleetHostOK("https://[fd00::1]:8443", []string{"[fd00::1]:8443"}) {
		t.Fatal("FleetHostOK rejected bracketed IPv6 host:port")
	}
	if !FleetHostOK("http://[::1]:9000", []string{"[::1]:9000"}) {
		t.Fatal("FleetHostOK rejected bracketed IPv6 loopback host:port")
	}
	if FleetHostOK("https://[fd00::1]:8443", []string{"[fd00::2]:8443"}) {
		t.Fatal("FleetHostOK accepted mismatched IPv6 host:port")
	}

	// HEAD /api/hello -> 200 empty body, minimal headers.
	req, _ := http.NewRequest(http.MethodHead, p.URL()+"/api/hello", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(body) != 0 {
		t.Fatalf("HEAD /api/hello: status=%d body=%q, want 200 empty", resp.StatusCode, string(body))
	}
	for k := range resp.Header {
		low := strings.ToLower(k)
		if low == "server" || low == "x-powered-by" || strings.HasPrefix(low, "x-a4sx") || strings.HasPrefix(low, "x-fleet") {
			t.Fatalf("unexpected header %s on HEAD /api/hello", k)
		}
	}
}

func TestAuthAndPathAllowlist(t *testing.T) {
	var seenPath string
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	p, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: "sk-ant-real-key-0123456789abcdef",
		Kind:        "anthropic",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := &http.Client{Timeout: 5 * time.Second}

	// Missing auth -> 401.
	resp, err := client.Post(p.URL()+"/v1/messages", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing auth: status=%d, want 401", resp.StatusCode)
	}

	// Wrong bearer -> 401.
	req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer wrong-secret")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong bearer: status=%d, want 401", resp.StatusCode)
	}

	// Disallowed path -> 404.
	req, _ = http.NewRequest(http.MethodPost, p.URL()+"/v1/secret-admin", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+p.Secret())
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("disallowed path: status=%d, want 404", resp.StatusCode)
	}

	// GET on allowed path -> 404.
	req, _ = http.NewRequest(http.MethodGet, p.URL()+"/v1/messages", nil)
	req.Header.Set("x-api-key", p.Secret())
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /v1/messages: status=%d, want 404", resp.StatusCode)
	}

	// Valid Bearer and valid x-api-key -> 200.
	for _, hdr := range []Header{
		{Name: "Authorization", Value: "Bearer " + p.Secret()},
		{Name: "x-api-key", Value: p.Secret()},
	} {
		req, _ = http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{"model":"claude"}`))
		req.Header.Set(hdr.Name, hdr.Value)
		resp, err = client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || seenPath != "/v1/messages" {
			t.Fatalf("auth %s: status=%d seenPath=%q", hdr.Name, resp.StatusCode, seenPath)
		}
	}
}

func TestHeaderFilteringAndKindAuthSwap(t *testing.T) {
	var gotHdr http.Header
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		gotHdr = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	})

	cases := []struct {
		name           string
		kind           string
		fleetToken     bool
		fleetHosts     []string
		wantAPIKey     string
		wantFleetToken string
		wantAuth       string
		wantFleetOp    string
		wantReferer    string
		wantStainless  string
	}{
		{
			name:           "fleet",
			kind:           "fleet",
			fleetToken:     true,
			fleetHosts:     []string{OriginOf(up.URL)},
			wantAPIKey:     "tok-real-upstream-0123456789abcdef",
			wantFleetToken: "tok-real-upstream-0123456789abcdef",
			wantFleetOp:    "alice",
			wantReferer:    "https://app.example",
			wantStainless:  "go-test",
		},
		{
			name:          "anthropic",
			kind:          "anthropic",
			wantAPIKey:    "tok-real-upstream-0123456789abcdef",
			wantFleetOp:   "", // X-Fleet-* stripped
			wantReferer:   "https://app.example",
			wantStainless: "go-test",
		},
		{
			name:          "openrouter",
			kind:          "openrouter",
			wantAuth:      "Bearer tok-real-upstream-0123456789abcdef",
			wantFleetOp:   "", // X-Fleet-* stripped
			wantReferer:   "https://app.example",
			wantStainless: "", // x-stainless-* not passed for openrouter
		},
	}

	client := &http.Client{Timeout: 5 * time.Second}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Start(Config{
				Upstream:    up.URL,
				UpstreamKey: "tok-real-upstream-0123456789abcdef",
				Kind:        tc.kind,
				FleetToken:  tc.fleetToken,
				FleetHosts:  tc.fleetHosts,
				Inject: []Header{
					{Name: "X-Fleet-Operator", Value: "alice"},
					{Name: "HTTP-Referer", Value: "https://app.example"},
					{Name: "X-Internal-Note", Value: "internal"},
				},
			})
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			defer p.Close()

			req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+p.Secret())
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Anthropic-Version", "2023-06-01")
			req.Header.Set("X-Stainless-Lang", "go-test")
			req.Header.Set("X-Random-Dropped", "nope")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()

			if got := gotHdr.Get("x-api-key"); got != tc.wantAPIKey {
				t.Errorf("x-api-key=%q, want %q", got, tc.wantAPIKey)
			}
			if got := gotHdr.Get("X-Fleet-Token"); got != tc.wantFleetToken {
				t.Errorf("X-Fleet-Token=%q, want %q", got, tc.wantFleetToken)
			}
			if got := gotHdr.Get("Authorization"); got != tc.wantAuth {
				t.Errorf("Authorization=%q, want %q", got, tc.wantAuth)
			}
			if got := gotHdr.Get("X-Fleet-Operator"); got != tc.wantFleetOp {
				t.Errorf("X-Fleet-Operator=%q, want %q", got, tc.wantFleetOp)
			}
			if got := gotHdr.Get("HTTP-Referer"); got != tc.wantReferer {
				t.Errorf("HTTP-Referer=%q, want %q", got, tc.wantReferer)
			}
			if got := gotHdr.Get("X-Stainless-Lang"); got != tc.wantStainless {
				t.Errorf("X-Stainless-Lang=%q, want %q", got, tc.wantStainless)
			}
			if got := gotHdr.Get("X-Random-Dropped"); got != "" {
				t.Errorf("X-Random-Dropped=%q, want empty", got)
			}
			if tc.kind == "openrouter" && gotHdr.Get("X-Internal-Note") != "" {
				t.Errorf("openrouter leaked X-Internal-Note=%q", gotHdr.Get("X-Internal-Note"))
			}
		})
	}
}

func TestStreamingSSEPassthrough(t *testing.T) {
	releaseSecond := make(chan struct{})
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		_, _ = w.Write([]byte("data: chunk1\n\n"))
		fl.Flush()
		<-releaseSecond
		_, _ = w.Write([]byte("data: chunk2\n\n"))
		fl.Flush()
	})

	p, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: "sk-stream-key-0123456789abcdef",
		Kind:        "anthropic",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{"stream":true}`))
	req.Header.Set("Authorization", "Bearer "+p.Secret())
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	rd := bufio.NewReader(resp.Body)
	line1Ch := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		ln, rerr := rd.ReadString('\n')
		if rerr != nil {
			errCh <- rerr
			return
		}
		line1Ch <- ln
	}()
	var line1 string
	select {
	case line1 = <-line1Ch:
	case rerr := <-errCh:
		t.Fatalf("read first SSE line before upstream finish: %v", rerr)
	case <-time.After(1 * time.Second):
		close(releaseSecond)
		t.Fatal("timed out waiting for first SSE chunk (flush missing?)")
	}
	if strings.TrimSpace(line1) != "data: chunk1" {
		t.Fatalf("first line=%q, want %q", line1, "data: chunk1")
	}
	// Release second chunk only AFTER confirming chunk1 arrived incrementally!
	close(releaseSecond)
	rest, err := io.ReadAll(rd)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rest), "data: chunk2") {
		t.Fatalf("missing chunk2 in %q", string(rest))
	}
}

func TestUpstreamRedirectNotFollowed(t *testing.T) {
	var targetHits atomic.Int32
	target := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprintf("redirect_%d", code), func(t *testing.T) {
			up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", target.URL+"/steal")
				w.WriteHeader(code)
			})
			p, err := Start(Config{
				Upstream:    up.URL,
				UpstreamKey: "sk-fleet-redirect-secret-0123456789",
				Kind:        "fleet",
				FleetToken:  true,
				FleetHosts:  []string{OriginOf(up.URL)},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()

			req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{"hi":1}`))
			req.Header.Set("Authorization", "Bearer "+p.Secret())
			c := &http.Client{
				Timeout:       5 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != code {
				t.Fatalf("status=%d, want %d", resp.StatusCode, code)
			}
			if hits := targetHits.Load(); hits != 0 {
				t.Fatalf("redirect target was hit %d times; credentials may have leaked!", hits)
			}
		})
	}
}

func TestReadHeaderTimeoutAndUpstreamIdleTimeout(t *testing.T) {
	t.Run("slow_request_header_timeout", func(t *testing.T) {
		up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
		p, err := Start(Config{
			Upstream:          up.URL,
			UpstreamKey:       "sk-to-key-0123456789abcdef",
			Kind:              "anthropic",
			ReadHeaderTimeout: 100 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if tr, ok := p.client.Transport.(*http.Transport); !ok || tr.Proxy != nil {
			t.Fatal("upstream transport Proxy must be nil (ignore env)")
		}

		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p.Port()), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("POST /v1/messages HTTP/1.1\r\n"))
		_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		buf := make([]byte, 16)
		_, rerr := conn.Read(buf)
		if rerr == nil {
			t.Fatal("expected server to close slow-header connection")
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatal("timed out waiting for server ReadHeaderTimeout to close connection")
		}
	})

	t.Run("upstream_mid_stream_idle_timeout", func(t *testing.T) {
		unblock := make(chan struct{})
		defer close(unblock)
		up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: first\n\n"))
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-unblock:
			}
		})
		p, err := Start(Config{
			Upstream:         up.URL,
			UpstreamKey:      "sk-idle-key-0123456789abcdef",
			Kind:             "anthropic",
			UpstreamReadIdle: 150 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if tr, ok := p.client.Transport.(*http.Transport); !ok || tr.Proxy != nil {
			t.Fatal("upstream transport Proxy must be nil (ignore env)")
		}

		req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+p.Secret())
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		done := make(chan struct{})
		go func() {
			_, _ = io.ReadAll(resp.Body)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("upstream mid-stream idle timeout did not cut off stalled stream")
		}
	})

	t.Run("slow_body_read_timeout", func(t *testing.T) {
		up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
		p, err := Start(Config{
			Upstream:        up.URL,
			UpstreamKey:     "sk-body-to-key-0123456789abcdef",
			Kind:            "anthropic",
			ClientIOTimeout: 150 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if tr, ok := p.client.Transport.(*http.Transport); !ok || tr.Proxy != nil {
			t.Fatal("upstream transport Proxy must be nil (ignore env)")
		}

		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p.Port()), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		head := fmt.Sprintf("POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\nContent-Length: 10\r\n\r\n{\"", p.Port(), p.Secret())
		if _, err := conn.Write([]byte(head)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		raw, rerr := io.ReadAll(conn)
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatal("timed out waiting for ClientIOTimeout on stalled request body")
		}
		if len(raw) > 0 && !strings.Contains(string(raw), "502") {
			t.Fatalf("expected 502 or close on slow body, got %q", string(raw))
		}
	})
}

func TestOptionsStarAndPercentEncodedPath(t *testing.T) {
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("upstream should not be hit for %s %s", r.Method, r.RequestURI)
		w.WriteHeader(http.StatusOK)
	})
	p, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: "sk-opt-key-0123456789abcdef",
		Kind:        "anthropic",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	sendRaw := func(rawReq string) string {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p.Port()), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte(rawReq)); err != nil {
			t.Fatal(err)
		}
		resp, err := io.ReadAll(conn)
		if err != nil {
			t.Fatal(err)
		}
		return string(resp)
	}

	// N1: OPTIONS * must go through Host (421), Origin (403), and auth (401), never 200.
	if got := sendRaw("OPTIONS * HTTP/1.1\r\nHost: evil.example:80\r\n\r\n"); !strings.Contains(got, "421") {
		t.Fatalf("OPTIONS * wrong Host: got %q, want 421", got)
	}
	if got := sendRaw(fmt.Sprintf("OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: https://evil.example\r\n\r\n", p.Port())); !strings.Contains(got, "403") {
		t.Fatalf("OPTIONS * with Origin: got %q, want 403", got)
	}
	if got := sendRaw(fmt.Sprintf("OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", p.Port())); !strings.Contains(got, "401") {
		t.Fatalf("OPTIONS * unauthenticated: got %q, want 401", got)
	}

	// N3: Percent-encoded path /v1%2Fmessages must NOT match /v1/messages (returns 404).
	if got := sendRaw(fmt.Sprintf("POST /v1%%2Fmessages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\nContent-Length: 2\r\n\r\n{}", p.Port(), p.Secret())); !strings.Contains(got, "404") {
		t.Fatalf("POST /v1%%2Fmessages: got %q, want 404", got)
	}
}

func TestSecurityMutationKillers(t *testing.T) {
	// N5a: authorized() must use subtle.ConstantTimeCompare (never == on p.secret).
	t.Run("constant_time_auth_compare", func(t *testing.T) {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "proxy.go", nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var sawCTCompare bool
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "authorized" {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "subtle" && sel.Sel.Name == "ConstantTimeCompare" {
						sawCTCompare = true
					}
				}
				return true
			})
		}
		if !sawCTCompare {
			t.Fatal("authorized() does not call subtle.ConstantTimeCompare")
		}
	})

	// N5b: upstream transport must ignore HTTP_PROXY / HTTPS_PROXY env vars (Proxy: nil).
	t.Run("upstream_ignores_proxy_env", func(t *testing.T) {
		t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
		t.Setenv("http_proxy", "http://127.0.0.1:1")
		t.Setenv("https_proxy", "http://127.0.0.1:1")
		t.Setenv("NO_PROXY", "")
		t.Setenv("no_proxy", "")

		up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"direct":true}`))
		})
		p, err := Start(Config{
			Upstream:    up.URL,
			UpstreamKey: "sk-noproxy-key-0123456789abcdef",
			Kind:        "anthropic",
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if tr, ok := p.client.Transport.(*http.Transport); !ok || tr.Proxy != nil {
			t.Fatal("upstream transport Proxy must be nil (ignore env)")
		}

		req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+p.Secret())
		c := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), `"direct":true`) {
			t.Fatalf("expected 200 direct response despite HTTP_PROXY, got status=%d body=%q", resp.StatusCode, string(b))
		}
	})

	// N5c: auth must be checked BEFORE reading a slow/large request body.
	t.Run("auth_checked_before_body_read", func(t *testing.T) {
		up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
		p, err := Start(Config{
			Upstream:        up.URL,
			UpstreamKey:     "sk-authfirst-key-0123456789abcdef",
			Kind:            "anthropic",
			ClientIOTimeout: 10 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if tr, ok := p.client.Transport.(*http.Transport); !ok || tr.Proxy != nil {
			t.Fatal("upstream transport Proxy must be nil (ignore env)")
		}

		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", p.Port()), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		head := fmt.Sprintf("POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer wrong\r\nContent-Length: 10000000\r\n\r\n", p.Port())
		if _, err := conn.Write([]byte(head)); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		raw, rerr := io.ReadAll(conn)
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatal("proxy blocked waiting for unauthenticated body instead of returning 401 immediately")
		}
		if !strings.Contains(string(raw), "401") {
			t.Fatalf("expected 401 immediately before body read, got %q", string(raw))
		}
	})
}

func TestSteadyLongStreamAndPauseSurvive(t *testing.T) {
	t.Run("steady_stream_resets_idle_timer", func(t *testing.T) {
		up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			for i := 0; i < 10; i++ {
				fmt.Fprintf(w, "data: %d\n\n", i)
				w.(http.Flusher).Flush()
				select {
				case <-r.Context().Done():
					return
				case <-time.After(80 * time.Millisecond):
				}
			}
			fmt.Fprint(w, "data: END\n\n")
		})
		p, err := Start(Config{
			Upstream:         up.URL,
			UpstreamKey:      "sk-steady-key-0123456789abcdef",
			Kind:             "anthropic",
			ClientIOTimeout:  300 * time.Millisecond,
			UpstreamReadIdle: 300 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if tr, ok := p.client.Transport.(*http.Transport); !ok || tr.Proxy != nil {
			t.Fatal("upstream transport Proxy must be nil (ignore env)")
		}
		req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+p.Secret())
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.Contains(string(b), "data: END") {
			t.Fatalf("steady stream cut off (idle.Reset missing?): got %q", string(b))
		}
	})

	t.Run("pause_longer_than_client_io_survives", func(t *testing.T) {
		up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "data: a\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(450 * time.Millisecond):
			}
			fmt.Fprint(w, "data: END\n\n")
		})
		p, err := Start(Config{
			Upstream:         up.URL,
			UpstreamKey:      "sk-pause-key-0123456789abcdef",
			Kind:             "anthropic",
			ClientIOTimeout:  250 * time.Millisecond,
			UpstreamReadIdle: 2 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		if tr, ok := p.client.Transport.(*http.Transport); !ok || tr.Proxy != nil {
			t.Fatal("upstream transport Proxy must be nil (ignore env)")
		}
		req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+p.Secret())
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if !strings.Contains(string(b), "data: END") {
			t.Fatalf("stream with pause > ClientIOTimeout cut off: %q", string(b))
		}
	})
}

func TestFailHintOn502_503_504(t *testing.T) {
	for _, code := range []int{502, 503, 504} {
		t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
			up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(code)
				_, _ = w.Write([]byte(`{"error":{"message":"upstream overloaded."}}`))
			})
			p, err := Start(Config{
				Upstream:    up.URL,
				UpstreamKey: "sk-hint-key-0123456789abcdef",
				Kind:        "fleet",
				FleetToken:  true,
				FleetHosts:  []string{OriginOf(up.URL)},
				FailHint:    "Run with --local-login instead.",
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
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			if resp.StatusCode != code {
				t.Fatalf("status=%d, want %d", resp.StatusCode, code)
			}
			var env struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(body, &env); err != nil {
				t.Fatalf("invalid json %q: %v", string(body), err)
			}
			want := fmt.Sprintf("a4sx reasoning-proxy: the a4sx router answered %d: upstream overloaded. Run with --local-login instead.", code)
			if env.Error.Message != want {
				t.Fatalf("message=%q, want %q", env.Error.Message, want)
			}
		})
	}
}

func TestConnectionCap32(t *testing.T) {
	entered := make(chan struct{}, MaxConnections+5)
	release := make(chan struct{})
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	})
	p, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: "sk-cap-key-0123456789abcdef",
		Kind:        "anthropic",
	})
	if err != nil {
		t.Fatal(err)
	}
	var closeOnce sync.Once
	closeRelease := func() { closeOnce.Do(func() { close(release) }) }
	defer func() {
		closeRelease()
		_ = p.Close()
	}()

	var wg sync.WaitGroup
	for i := 0; i < MaxConnections; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &http.Client{Timeout: 10 * time.Second}
			req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
			req.Header.Set("Authorization", "Bearer "+p.Secret())
			resp, err := c.Do(req)
			if err == nil {
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}
		}()
	}

	// Wait until all 32 requests are active inside the upstream handler.
	for i := 0; i < MaxConnections; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %d concurrent requests (got %d)", MaxConnections, i)
		}
	}

	// 33rd connection must be refused/closed immediately without hanging.
	extraClient := &http.Client{Timeout: 2 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, p.URL()+"/_a4sx/health", nil)
	resp, err := extraClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected 33rd connection to be rejected while %d slots are full, got status %d", MaxConnections, resp.StatusCode)
	}

	// Unblock and wait for clean completion.
	closeRelease()
	wg.Wait()
	_ = p.Shutdown(context.Background())
}

func TestUpstreamValidationAndFleetGuards(t *testing.T) {
	// Plain HTTP to public hostname or public IP must fail.
	for _, bad := range []string{"http://api.anthropic.com", "http://8.8.8.8:8080", "ftp://127.0.0.1:8080", "not-a-url"} {
		if _, _, _, _, err := CheckUpstream(bad); err == nil {
			t.Errorf("CheckUpstream(%q) succeeded, want error", bad)
		}
	}
	// HTTPS and loopback / RFC1918 plain HTTP must succeed.
	for _, good := range []string{"https://api.anthropic.com/v1", "http://127.0.0.1:8078", "http://localhost:8078", "http://10.1.2.3:8078", "http://192.168.1.5:8078", "http://172.16.0.1:8078"} {
		if _, _, _, _, err := CheckUpstream(good); err != nil {
			t.Errorf("CheckUpstream(%q) failed: %v", good, err)
		}
	}
	// Fleet token to non-fleet host must fail.
	if _, err := Start(Config{
		Upstream:    "https://api.anthropic.com",
		UpstreamKey: "sk-fleet-0123456789abcdef",
		Kind:        "fleet",
		FleetToken:  true,
	}); err == nil {
		t.Error("expected Start to refuse fleet token to non-fleet host")
	}
	// Fleet token with kind=anthropic must fail.
	if _, err := Start(Config{
		Upstream:    "https://api.anthropic.com",
		UpstreamKey: "sk-fleet-0123456789abcdef",
		Kind:        "anthropic",
		FleetToken:  true,
	}); err == nil {
		t.Error("expected Start to refuse fleet token with kind=anthropic")
	}
	// Unknown kind must fail.
	if _, err := Start(Config{
		Upstream:    "https://api.anthropic.com",
		UpstreamKey: "sk-0123456789abcdef",
		Kind:        "gemini-messages",
	}); err == nil {
		t.Error("expected Start to refuse unsupported kind")
	}
}

func TestChildEnvScrubbing(t *testing.T) {
	upstreamKey := "sk-super-secret-upstream-key-999"
	in := map[string]string{
		"PATH":                     "/usr/bin",
		"ANTHROPIC_API_KEY":        "old-key",
		"ANTHROPIC_AUTH_TOKEN":     "old-token",
		"ANTHROPIC_CUSTOM_HEADERS": "X-Foo: bar",
		"EMIT_TOKEN_FILE":          "/tmp/tok",
		"POLARIS_SESSION":          "old-polaris",
		"AMDX_DEFAULT_HEADERS":     "X-Old: 1",
		"LEAKY_VAR":                "prefix-" + upstreamKey + "-suffix",
		"NO_PROXY":                 "internal.corp",
	}
	out := ChildEnv(in, 43210, "local-secret-xyz", upstreamKey)

	for _, gone := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_CUSTOM_HEADERS", "EMIT_TOKEN_FILE", "POLARIS_SESSION", "AMDX_DEFAULT_HEADERS", "LEAKY_VAR"} {
		if _, ok := out[gone]; ok {
			t.Errorf("expected %s to be scrubbed from ChildEnv", gone)
		}
	}
	if out["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:43210" {
		t.Errorf("ANTHROPIC_BASE_URL=%q", out["ANTHROPIC_BASE_URL"])
	}
	if out["ANTHROPIC_AUTH_TOKEN"] != "local-secret-xyz" {
		t.Errorf("ANTHROPIC_AUTH_TOKEN=%q", out["ANTHROPIC_AUTH_TOKEN"])
	}
	if out["NO_PROXY"] != "internal.corp,127.0.0.1,localhost" {
		t.Errorf("NO_PROXY=%q", out["NO_PROXY"])
	}
	if out["no_proxy"] != "127.0.0.1,localhost" && runtime.GOOS != "windows" {
		t.Errorf("no_proxy=%q", out["no_proxy"])
	}
}

func TestChildEnvWindowsCaseFolding(t *testing.T) {
	in := map[string]string{
		"Path":                 `C:\Windows\System32`,
		"Anthropic_Base_Url":   "https://bypass.example",
		"anthropic_api_key":    "sk-personal-key",
		"Anthropic_Auth_Token": "old-tok",
		"no_proxy":             "corp.local",
		"No_Proxy":             "intranet.local",
	}
	out := childEnvWithOS(in, 54321, "win-secret", "upstream-secret", true)
	for k := range out {
		if k != "ANTHROPIC_BASE_URL" && strings.EqualFold(k, "ANTHROPIC_BASE_URL") {
			t.Errorf("duplicate case variant %q survived", k)
		}
		if strings.EqualFold(k, "ANTHROPIC_API_KEY") {
			t.Errorf("lowercase/mixed %q survived", k)
		}
		if k != "NO_PROXY" && strings.EqualFold(k, "NO_PROXY") {
			t.Errorf("duplicate NO_PROXY variant %q survived", k)
		}
	}
	if out["ANTHROPIC_BASE_URL"] != "http://127.0.0.1:54321" {
		t.Errorf("ANTHROPIC_BASE_URL=%q", out["ANTHROPIC_BASE_URL"])
	}
	if out["ANTHROPIC_AUTH_TOKEN"] != "win-secret" {
		t.Errorf("ANTHROPIC_AUTH_TOKEN=%q", out["ANTHROPIC_AUTH_TOKEN"])
	}
	if want := "intranet.local,corp.local,127.0.0.1,localhost"; out["NO_PROXY"] != want {
		t.Errorf("NO_PROXY=%q, want deterministic %q", out["NO_PROXY"], want)
	}
}

func TestFileLogRotationPermissionsAndSymlinkRefusal(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "reasoning-proxy.log")
	logFn := NewFileLog(logPath, 128)

	logFn("line one " + strings.Repeat("a", 80))
	logFn("line two " + strings.Repeat("b", 80))
	logFn("line three")

	fi, err := os.Lstat(logPath)
	if err != nil {
		t.Fatalf("stat log: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("log mode=%#o, want 0600", fi.Mode().Perm())
	}
	rotPath := logPath + ".1"
	rfi, err := os.Lstat(rotPath)
	if err != nil {
		t.Fatalf("expected rotated log %s: %v", rotPath, err)
	}
	if runtime.GOOS != "windows" && rfi.Mode().Perm() != 0o600 {
		t.Fatalf("rotated log mode=%#o, want 0600", rfi.Mode().Perm())
	}

	// Symlink refusal (skip if OS/user cannot create symlinks without privileges).
	target := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "symlink.log")
	if err := os.Symlink(target, linkPath); err == nil {
		symLog := NewFileLog(linkPath, 1024)
		symLog("should-not-write-through-symlink")
		got, _ := os.ReadFile(target)
		if string(got) != "untouched" {
			t.Fatalf("logger wrote through symlink! target=%q", string(got))
		}
	}
}

// TestNoSecretLeakInLogsOrErrors drives known sentinel secrets (local bearer secret,
// initial router token, and renewed router token) through every log and error path
// and asserts ZERO occurrences in logs or HTTP error responses.
func TestNoSecretLeakInLogsOrErrors(t *testing.T) {
	const (
		sentinelLocal   = "SENTINEL_LOCAL_BEARER_9f8e7d6c5b4a3210"
		sentinelRouter1 = "SENTINEL_ROUTER_TOKEN_ONE_112233445566"
		sentinelRouter2 = "SENTINEL_ROUTER_TOKEN_TWO_665544332211"
	)
	sentinels := []string{sentinelLocal, sentinelRouter1, sentinelRouter2}

	var mu sync.Mutex
	step := 0
	up := newTestUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		step++
		s := step
		mu.Unlock()
		switch s {
		case 1:
			// Trigger router-rejected 401 -> renew to sentinelRouter2
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"router: caller token not accepted (expired)"}}`))
		case 2:
			// Succeed after renewal; verify renewed token was actually sent
			if r.Header.Get("X-Fleet-Token") != sentinelRouter2 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case 3:
			// Trigger 503 fail-hint with upstream echoing headers in error body
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"router busy"}}`))
		case 4:
			// Non-router 401: upstream echoes a header; passed through raw (writeBuffered),
			// but proxy log must still never contain any secret.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"provider 401 saw ` + r.Header.Get("X-Fleet-Token") + `"}}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	dir := t.TempDir()
	logPath := filepath.Join(dir, "reasoning-proxy.log")
	fileLog := NewFileLog(logPath, DefaultLogMaxBytes)

	p, err := Start(Config{
		Upstream:    up.URL,
		UpstreamKey: sentinelRouter1,
		Kind:        "fleet",
		FleetToken:  true,
		FleetHosts:  []string{OriginOf(up.URL)},
		FailHint:    "Try --local-login.",
		Secret:      sentinelLocal,
		Log:         fileLog,
		Renew: func() (string, time.Time, error) {
			return sentinelRouter2, time.Now().Add(2 * time.Hour), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := &http.Client{Timeout: 5 * time.Second}
	var responses bytes.Buffer

	doReq := func(req *http.Request, wantStatus int, recordResp bool) {
		t.Helper()
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request %s %s failed: %v", req.Method, req.URL.Path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != wantStatus {
			t.Fatalf("%s %s: status=%d, want %d; body=%s", req.Method, req.URL.Path, resp.StatusCode, wantStatus, string(b))
		}
		if recordResp {
			responses.Write(b)
			responses.WriteByte('\n')
			for k, vals := range resp.Header {
				responses.WriteString(k + ":" + strings.Join(vals, ",") + "\n")
			}
		}
	}

	// 1. 403 Origin
	req, _ := http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Authorization", "Bearer "+sentinelLocal)
	doReq(req, http.StatusForbidden, true)

	// 2. 421 Wrong Host
	req, _ = http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
	req.Host = "evil.example:80"
	req.Header.Set("Authorization", "Bearer "+sentinelLocal)
	doReq(req, http.StatusMisdirectedRequest, true)

	// 3. 401 Wrong Auth
	req, _ = http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer wrong")
	doReq(req, http.StatusUnauthorized, true)

	// 4. 404 Not Forwarded
	req, _ = http.NewRequest(http.MethodGet, p.URL()+"/v1/nope", nil)
	req.Header.Set("Authorization", "Bearer "+sentinelLocal)
	doReq(req, http.StatusNotFound, true)

	// 5. 401 router-rejected -> renew -> 200 (confirms renewal ran and succeeded)
	req, _ = http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{"hi":1}`))
	req.Header.Set("Authorization", "Bearer "+sentinelLocal)
	doReq(req, http.StatusOK, true)

	// 6. 503 fail-hint
	req, _ = http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{"hi":2}`))
	req.Header.Set("Authorization", "Bearer "+sentinelLocal)
	doReq(req, http.StatusServiceUnavailable, true)

	// 7. Non-router 401 from echoing upstream (raw passthrough intended; log must remain clean)
	req, _ = http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{"hi":3}`))
	req.Header.Set("Authorization", "Bearer "+sentinelLocal)
	doReq(req, http.StatusUnauthorized, false)

	// 8. 502 upstream unreachable (close upstream first)
	up.Close()
	req, _ = http.NewRequest(http.MethodPost, p.URL()+"/v1/messages", strings.NewReader(`{"hi":4}`))
	req.Header.Set("Authorization", "Bearer "+sentinelLocal)
	doReq(req, http.StatusBadGateway, true)

	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if len(logBytes) == 0 {
		t.Fatal("expected non-empty proxy log")
	}

	for _, s := range sentinels {
		if strings.Contains(string(logBytes), s) {
			t.Fatalf("SECRET LEAKED IN LOG (%q):\n%s", s, string(logBytes))
		}
		if strings.Contains(responses.String(), s) {
			t.Fatalf("SECRET LEAKED IN HTTP RESPONSE (%q):\n%s", s, responses.String())
		}
	}
}

type failingFlushWriter struct {
	hdr     http.Header
	status  int
	buf     bytes.Buffer
	flushes int
	failAt  int
	err     error
}

func (w *failingFlushWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = make(http.Header)
	}
	return w.hdr
}

func (w *failingFlushWriter) WriteHeader(code int) { w.status = code }

func (w *failingFlushWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }

func (w *failingFlushWriter) FlushError() error {
	w.flushes++
	if w.failAt > 0 && w.flushes >= w.failAt {
		return w.err
	}
	return nil
}

type noFlushWriter struct {
	hdr    http.Header
	status int
	buf    bytes.Buffer
}

func (w *noFlushWriter) Header() http.Header {
	if w.hdr == nil {
		w.hdr = make(http.Header)
	}
	return w.hdr
}

func (w *noFlushWriter) WriteHeader(code int)        { w.status = code }
func (w *noFlushWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }

type trackingReadCloser struct {
	chunks []string
	reads  int
	closed bool
}

func (r *trackingReadCloser) Read(p []byte) (int, error) {
	if r.reads >= len(r.chunks) {
		return 0, io.EOF
	}
	n := copy(p, r.chunks[r.reads])
	r.reads++
	return n, nil
}

func (r *trackingReadCloser) Close() error {
	r.closed = true
	return nil
}

func TestStreamResponseAbortsOnFlushError(t *testing.T) {
	t.Run("initial_flush_error", func(t *testing.T) {
		var logs []string
		p := &Proxy{
			clientIO:     time.Second,
			upstreamIdle: time.Second,
			logFn:        func(s string) { logs = append(logs, s) },
		}
		fw := &failingFlushWriter{failAt: 1, err: errors.New("broken pipe")}
		rc := http.NewResponseController(fw)
		body := &trackingReadCloser{chunks: []string{"chunk1", "chunk2"}}
		resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: body}
		_, cancel := context.WithCancel(context.Background())
		defer cancel()

		p.streamResponse(fw, rc, resp, "/v1/messages", time.Now(), cancel)

		if !body.closed {
			t.Fatal("expected resp.Body to be closed")
		}
		if body.reads != 0 {
			t.Fatalf("expected 0 reads after initial flush failure, got %d", body.reads)
		}
		if len(logs) == 0 || !strings.Contains(logs[0], "client flush") {
			t.Fatalf("expected client flush log, got %v", logs)
		}
	})

	t.Run("mid_stream_flush_error", func(t *testing.T) {
		var logs []string
		p := &Proxy{
			clientIO:     time.Second,
			upstreamIdle: time.Second,
			logFn:        func(s string) { logs = append(logs, s) },
		}
		fw := &failingFlushWriter{failAt: 2, err: errors.New("broken pipe")}
		rc := http.NewResponseController(fw)
		body := &trackingReadCloser{chunks: []string{"chunk1", "chunk2", "chunk3"}}
		resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: body}
		_, cancel := context.WithCancel(context.Background())
		defer cancel()

		p.streamResponse(fw, rc, resp, "/v1/messages", time.Now(), cancel)

		if !body.closed {
			t.Fatal("expected resp.Body to be closed")
		}
		if body.reads != 1 {
			t.Fatalf("expected stream to stop after 1 read on flush failure, got %d", body.reads)
		}
		if len(logs) == 0 || !strings.Contains(logs[0], "client flush") {
			t.Fatalf("expected client flush log, got %v", logs)
		}
	})

	t.Run("err_not_supported_continues", func(t *testing.T) {
		p := &Proxy{
			clientIO:     time.Second,
			upstreamIdle: time.Second,
		}
		nw := &noFlushWriter{}
		rc := http.NewResponseController(nw)
		body := &trackingReadCloser{chunks: []string{"chunk1", "chunk2"}}
		resp := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: body}
		_, cancel := context.WithCancel(context.Background())
		defer cancel()

		p.streamResponse(nw, rc, resp, "/v1/messages", time.Now(), cancel)

		if !body.closed {
			t.Fatal("expected resp.Body to be closed")
		}
		if nw.buf.String() != "chunk1chunk2" {
			t.Fatalf("got body %q, want %q", nw.buf.String(), "chunk1chunk2")
		}
	})
}
