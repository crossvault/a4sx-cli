package cli

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestParseWinProxyServer(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		scheme string
		want   string
	}{
		{"single bare host:port for https", "proxy.corp.local:8080", "https", "http://proxy.corp.local:8080"},
		{"single http url for http", "http://proxy.corp.local:3128", "http", "http://proxy.corp.local:3128"},
		{"single https url for https", "https://proxy.corp.local:8443", "https", "https://proxy.corp.local:8443"},
		{"single ipv6", "[::1]:8080", "https", "http://[::1]:8080"},
		{"per-scheme select http", "http=h1.corp:8080;https=h2.corp:8443", "http", "http://h1.corp:8080"},
		{"per-scheme select https", "http=h1.corp:8080;https=h2.corp:8443", "https", "http://h2.corp:8443"},
		{"per-scheme case-insensitive", "HTTP=h1.corp:8080;HTTPS=https://h2.corp:8443", "https", "https://h2.corp:8443"},
		{"per-scheme missing https", "http=h1.corp:8080;ftp=f1.corp:21", "https", ""},
		{"socks ignored", "socks=s1.corp:1080", "https", ""},
		{"ftp scheme ignored", "ftp://f1.corp:21", "https", ""},
		{"empty", "", "https", ""},
		{"control char rejected", "proxy.corp:8080\r\nX-Inject: 1", "https", ""},
		{"missing host rejected", ":8080", "https", ""},
		{"bad port rejected", "proxy.corp:abc", "https", ""},
		{"port zero rejected", "proxy.corp:0", "https", ""},
		{"port 65536 rejected", "proxy.corp:65536", "https", ""},
		{"port 99999 rejected", "proxy.corp:99999", "https", ""},
		{"port min boundary accepted", "proxy.corp:1", "https", "http://proxy.corp:1"},
		{"port max boundary accepted", "proxy.corp:65535", "https", "http://proxy.corp:65535"},
		{"userinfo rejected", "http://user:pass@proxy.corp:8080", "https", ""},
		{"bare userinfo rejected", "user@proxy.corp:8080", "https", ""},
		{"path rejected", "http://proxy.corp:8080/proxy", "https", ""},
		{"trailing slash path rejected", "http://proxy.corp:8080/", "https", ""},
		{"query rejected", "http://proxy.corp:8080?a=1", "https", ""},
		{"fragment rejected", "http://proxy.corp:8080#frag", "https", ""},
		{"unsupported request scheme", "proxy.corp:8080", "ws", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseWinProxyServer(tc.raw, tc.scheme)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			gotStr := ""
			if got != nil {
				gotStr = got.String()
			}
			if gotStr != tc.want {
				t.Fatalf("parseWinProxyServer(%q, %q) = %q, want %q", tc.raw, tc.scheme, gotStr, tc.want)
			}
		})
	}
}

func TestHostMatchesWinProxyOverride(t *testing.T) {
	cases := []struct {
		name     string
		hostPort string
		hostname string
		override string
		want     bool
	}{
		{"local matches dotless", "intranet:8080", "intranet", "<local>", true},
		{"local skips fqdn", "api.example.com:443", "api.example.com", "<local>", false},
		{"local skips ipv4", "10.0.0.5:443", "10.0.0.5", "<local>", false},
		{"wildcard domain match", "sub.corp.local:443", "sub.corp.local", "*.corp.local;10.*", true},
		{"wildcard domain miss", "corp.example.com:443", "corp.example.com", "*.corp.local", false},
		{"wildcard ip prefix match", "10.24.1.9:443", "10.24.1.9", "*.corp.local;10.*", true},
		{"exact host case-insensitive", "Git.Corp.Local:443", "Git.Corp.Local", "git.corp.local", true},
		{"host with port match", "svc.corp.local:8443", "svc.corp.local", "svc.corp.local:8443", true},
		{"host with port miss", "svc.corp.local:443", "svc.corp.local", "svc.corp.local:8443", false},
		{"bracketed ipv6 with port match", "[::1]:8080", "::1", "[::1]:8080", true},
		{"bracketed ipv6 with port miss", "[::1]:9090", "::1", "[::1]:8080", false},
		{"bracketed ipv6 bare match", "[::1]:8080", "::1", "[::1]", true},
		{"bracketed ipv6 non-loopback port match", "[2001:db8::1]:8443", "2001:db8::1", "[2001:db8::1]:8443", true},
		{"bracketed ipv6 non-loopback port miss", "[2001:db8::1]:443", "2001:db8::1", "[2001:db8::1]:8443", false},
		{"bracketed ipv6 wildcard port match", "[2001:db8::1]:8443", "2001:db8::1", "[2001:db8::*]:8443", true},
		{"empty override", "api.example.com:443", "api.example.com", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hostMatchesWinProxyOverride(tc.hostPort, tc.hostname, tc.override); got != tc.want {
				t.Fatalf("hostMatchesWinProxyOverride(%q, %q, %q) = %v, want %v",
					tc.hostPort, tc.hostname, tc.override, got, tc.want)
			}
		})
	}
}

func TestProxyFromEnvironmentOrSystem(t *testing.T) {
	mustReq := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}

	// Nil request safety.
	if u, err := ProxyFromEnvironmentOrSystem(nil); u != nil || err != nil {
		t.Fatalf("nil req: got (%v, %v), want (nil, nil)", u, err)
	}

	// Registry enabled, no env vars -> uses Windows system proxy.
	restore := OverrideProxySourcesForTest(
		func() (SystemProxyConfig, error) {
			return SystemProxyConfig{
				Enabled:  true,
				Server:   "http=h1.corp:8080;https=h2.corp:8443",
				Override: "*.internal.corp;<local>",
			}, nil
		},
		func(string) string { return "" },
		nil,
	)
	t.Cleanup(restore)

	got, err := ProxyFromEnvironmentOrSystem(mustReq("https://api.example.com/v1"))
	if err != nil || got == nil || got.String() != "http://h2.corp:8443" {
		t.Fatalf("system https proxy: got (%v, %v), want http://h2.corp:8443", got, err)
	}
	got, err = ProxyFromEnvironmentOrSystem(mustReq("http://api.example.com/v1"))
	if err != nil || got == nil || got.String() != "http://h1.corp:8080" {
		t.Fatalf("system http proxy: got (%v, %v), want http://h1.corp:8080", got, err)
	}

	// Override match -> direct.
	if got, err := ProxyFromEnvironmentOrSystem(mustReq("https://svc.internal.corp/v1")); err != nil || got != nil {
		t.Fatalf("override bypass: got (%v, %v), want (nil, nil)", got, err)
	}
	if got, err := ProxyFromEnvironmentOrSystem(mustReq("https://intranet/v1")); err != nil || got != nil {
		t.Fatalf("<local> bypass: got (%v, %v), want (nil, nil)", got, err)
	}

	// Loopback (incl. IPv4-mapped IPv6) ALWAYS bypasses system proxy.
	for _, target := range []string{
		"http://127.0.0.1:8080/x",
		"http://localhost:3000/x",
		"http://[::1]:9000/x",
		"http://[::ffff:127.0.0.1]:8080/x",
	} {
		if got, err := ProxyFromEnvironmentOrSystem(mustReq(target)); err != nil || got != nil {
			t.Fatalf("loopback %s: got (%v, %v), want (nil, nil)", target, got, err)
		}
	}

	// Env var takes precedence over system proxy, including NO_PROXY exclusion.
	envProxyURL, _ := url.Parse("http://env-proxy.corp:3128")
	restoreEnv := OverrideProxySourcesForTest(
		nil,
		func(k string) string {
			if k == "HTTPS_PROXY" {
				return envProxyURL.String()
			}
			return ""
		},
		func(r *http.Request) (*url.URL, error) {
			if r.URL.Hostname() == "bypass.example.com" {
				return nil, nil
			}
			return envProxyURL, nil
		},
	)
	defer restoreEnv()
	got, err = ProxyFromEnvironmentOrSystem(mustReq("https://api.example.com/v1"))
	if err != nil || got == nil || got.String() != "http://env-proxy.corp:3128" {
		t.Fatalf("env precedence: got (%v, %v), want http://env-proxy.corp:3128", got, err)
	}
	// Because HTTPS_PROXY is set in env, NO_PROXY must NOT fall through to registry!
	got, err = ProxyFromEnvironmentOrSystem(mustReq("https://bypass.example.com/v1"))
	if err != nil || got != nil {
		t.Fatalf("env NO_PROXY authoritative: got (%v, %v), want (nil, nil)", got, err)
	}

	// Disabled proxy -> direct connection (nil, nil).
	restoreDis := OverrideProxySourcesForTest(
		func() (SystemProxyConfig, error) {
			return SystemProxyConfig{Enabled: false, Server: "proxy.corp:8080"}, nil
		},
		func(string) string { return "" },
		nil,
	)
	defer restoreDis()
	if got, err := ProxyFromEnvironmentOrSystem(mustReq("https://api.example.com/v1")); err != nil || got != nil {
		t.Fatalf("disabled proxy: got (%v, %v), want (nil, nil)", got, err)
	}

	// Unreadable proxy setting returns one clear error sentence and NEVER falls back to direct.
	restoreErr := OverrideProxySourcesForTest(
		func() (SystemProxyConfig, error) {
			return SystemProxyConfig{}, errors.New("access denied")
		},
		func(string) string { return "" },
		nil,
	)
	defer restoreErr()
	got, err = ProxyFromEnvironmentOrSystem(mustReq("https://api.example.com/v1"))
	if got != nil || !errors.Is(err, ErrSystemProxyUnreadable) {
		t.Fatalf("registry error: got (%v, %v), want (nil, ErrSystemProxyUnreadable)", got, err)
	}
	if strings.Count(err.Error(), ".") != 1 || !strings.HasSuffix(err.Error(), ".") {
		t.Fatalf("unreadable proxy error should be one clear sentence, got %q", err.Error())
	}
}

func TestUnreadableSystemProxyNeverConnectsDirect(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Use a non-loopback target URL in ProxyFromEnvironmentOrSystem check AND verify
	// http.Transport aborts immediately on proxy error without dialing directly.
	restore := OverrideProxySourcesForTest(
		func() (SystemProxyConfig, error) {
			return SystemProxyConfig{}, errors.New("access denied")
		},
		func(string) string { return "" },
		nil,
	)
	defer restore()

	tr := &http.Transport{Proxy: ProxyFromEnvironmentOrSystem}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr}
	resp, err := client.Get("http://non-loopback.invalid/ping")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected error when system proxy cannot be read")
	}
	if !errors.Is(err, ErrSystemProxyUnreadable) {
		t.Fatalf("got error %v, want ErrSystemProxyUnreadable", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("unexpected direct hit: %d", hits.Load())
	}
}

func TestStandaloneNoProxyHonoredBeforeSystemProxy(t *testing.T) {
	mustReq := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}

	cases := []struct {
		name       string
		envKey     string
		noProxy    string
		target     string
		wantBypass bool
	}{
		{"uppercase wildcard", "NO_PROXY", "*", "https://api.example.com/v1", true},
		{"lowercase exact host", "no_proxy", "api.example.com", "https://api.example.com/v1", true},
		{"lowercase suffix", "no_proxy", ".example.com", "https://sub.example.com/v1", true},
		{"domain non-match reads system proxy", "NO_PROXY", "internal.corp", "https://api.example.com/v1", false},
		{"partial suffix non-match", "NO_PROXY", "example.com", "https://notexample.com/v1", false},
		{"cidr ipv4 match", "NO_PROXY", "10.0.0.0/8", "http://10.42.1.2:8080/x", true},
		{"cidr mapped ipv6 match", "NO_PROXY", "10.0.0.0/8", "http://[::ffff:10.42.1.2]:8080/x", true},
		{"host port match", "NO_PROXY", "svc.corp:8443", "https://svc.corp:8443/v1", true},
		{"host port miss", "NO_PROXY", "svc.corp:8443", "https://svc.corp:443/v1", false},
		{"ipv6 bracket port match", "NO_PROXY", "[2001:db8::1]:8443", "https://[2001:db8::1]:8443/v1", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var readerCalls atomic.Int32
			restore := OverrideProxySourcesForTest(
				func() (SystemProxyConfig, error) {
					readerCalls.Add(1)
					return SystemProxyConfig{Enabled: true, Server: "proxy.corp:8080"}, nil
				},
				func(k string) string {
					if k == tc.envKey {
						return tc.noProxy
					}
					return ""
				},
				nil,
			)
			defer restore()

			got, err := ProxyFromEnvironmentOrSystem(mustReq(tc.target))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantBypass {
				if got != nil {
					t.Fatalf("expected bypass, got proxy %v", got)
				}
				if readerCalls.Load() != 0 {
					t.Fatalf("expected system proxy reader NOT to be called, got %d calls", readerCalls.Load())
				}
			} else {
				if got == nil || got.String() != "http://proxy.corp:8080" {
					t.Fatalf("expected system proxy, got %v", got)
				}
				if readerCalls.Load() != 1 {
					t.Fatalf("expected 1 system proxy reader call, got %d", readerCalls.Load())
				}
			}
		})
	}
}

func TestIsLoopbackProxyHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"localhost", true},
		{"LOCALHOST.", true},
		{"api.localhost", true},
		{"127.0.0.1", true},
		{"127.5.6.7", true},
		{"::1", true},
		{"[::1]", true},
		{"::ffff:127.0.0.1", true},
		{"[::ffff:127.0.0.1]", true},
		{"::ffff:127.0.0.2", true},
		{"0:0:0:0:0:ffff:7f00:1", true},
		{"::ffff:10.0.0.1", false},
		{"::ffff:8.8.8.8", false},
		{"example.com", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isLoopbackProxyHost(tc.host); got != tc.want {
			t.Fatalf("isLoopbackProxyHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestOverrideProxySourcesForTestConcurrentSafe(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://api.example.com/v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				restore := OverrideProxySourcesForTest(
					func() (SystemProxyConfig, error) {
						return SystemProxyConfig{Enabled: true, Server: "proxy.corp:8080"}, nil
					},
					func(string) string { return "" },
					nil,
				)
				_, _ = ProxyFromEnvironmentOrSystem(req)
				restore()
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_, _ = ProxyFromEnvironmentOrSystem(req)
			}
		}()
	}
	wg.Wait()
}

func TestDetectSystemProxyMode(t *testing.T) {
	cases := []struct {
		name   string
		env    map[string]string
		cfg    SystemProxyConfig
		cfgErr error
		want   string
	}{
		{
			name: "none when env and registry empty",
			want: "none",
		},
		{
			name: "https proxy env",
			env:  map[string]string{"HTTPS_PROXY": "http://proxy.corp:8080"},
			want: "http_env",
		},
		{
			name: "all proxy lowercase env",
			env:  map[string]string{"all_proxy": "http://proxy.corp:8080"},
			want: "http_env",
		},
		{
			name: "windows manual registry proxy",
			cfg:  SystemProxyConfig{Enabled: true, Server: "proxy.corp:8080"},
			want: "manual",
		},
		{
			name: "windows pac autoconfig url",
			cfg:  SystemProxyConfig{AutoConfigURL: "http://pac.corp/proxy.pac"},
			want: "pac",
		},
		{
			name: "manual takes precedence over pac when enabled",
			cfg:  SystemProxyConfig{Enabled: true, Server: "proxy.corp:8080", AutoConfigURL: "http://pac.corp/proxy.pac"},
			want: "manual",
		},
		{
			name: "disabled manual falls back to pac if configured",
			cfg:  SystemProxyConfig{Enabled: false, Server: "proxy.corp:8080", AutoConfigURL: "http://pac.corp/proxy.pac"},
			want: "pac",
		},
		{
			name:   "unreadable registry reports unknown",
			cfgErr: errors.New("access denied"),
			want:   "unknown",
		},
		{
			name:   "env wins over unreadable registry",
			env:    map[string]string{"HTTP_PROXY": "http://proxy.corp:8080"},
			cfgErr: errors.New("access denied"),
			want:   "http_env",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			restore := OverrideProxySourcesForTest(
				func() (SystemProxyConfig, error) { return tc.cfg, tc.cfgErr },
				func(k string) string { return tc.env[k] },
				nil,
			)
			defer restore()
			if got := DetectSystemProxyMode(); got != tc.want {
				t.Fatalf("DetectSystemProxyMode() = %q, want %q", got, tc.want)
			}
		})
	}
}
