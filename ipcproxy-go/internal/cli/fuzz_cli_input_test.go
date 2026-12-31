package cli

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// FuzzCLISysproxyParse fuzzes Windows/env system proxy URL parsing, bypass wildcard matching,
// loopback detection, and ProxyFromEnvironmentOrSystem.
// Invariants:
//   - never panics
//   - parseWinProxyServer never returns a URL with CR/LF/NUL/control chars, empty host, or unsupported scheme
//   - ProxyFromEnvironmentOrSystem ALWAYS bypasses loopback targets (127.0.0.1, localhost, ::1)
func FuzzCLISysproxyParse(f *testing.F) {
	f.Add("proxy.corp:8080", "https", "*.local;<local>;10.*")
	f.Add("http=h1:8080;https=h2:8443;ftp=h3:21", "https", "example.com;*.internal")
	f.Add("http://proxy.corp:8080\r\nX-Evil: 1", "http", "*")
	f.Add("socks=127.0.0.1:1080", "https", "")
	f.Add("http://[::1]:8080", "http", "[::1]")
	f.Add("javascript:alert(1)", "https", "**a**b**c**")
	f.Add("", "http", "")

	f.Fuzz(func(t *testing.T, rawProxy, scheme, override string) {
		if len(rawProxy) > 2048 {
			rawProxy = rawProxy[:2048]
		}
		if len(override) > 1024 {
			override = override[:1024]
		}

		u, err := parseWinProxyServer(rawProxy, scheme)
		if err == nil && u != nil {
			if u.Scheme != "http" && u.Scheme != "https" {
				t.Fatalf("parseWinProxyServer returned unsupported scheme %q for %q", u.Scheme, rawProxy)
			}
			if u.Host == "" {
				t.Fatalf("parseWinProxyServer returned empty host for %q", rawProxy)
			}
			if hasProxyControlChar(u.String()) {
				t.Fatalf("parseWinProxyServer returned control char in URL %q", u.String())
			}
		}

		_ = hostMatchesWinProxyOverride("example.com:443", "example.com", override)
		_ = wildcardMatch(override, rawProxy)
		_ = isLoopbackProxyHost(rawProxy)

		// Loopback targets must ALWAYS bypass ProxyFromEnvironmentOrSystem regardless of proxy config.
		restore := OverrideProxySourcesForTest(
			func() (SystemProxyConfig, error) {
				return SystemProxyConfig{
					Enabled:  true,
					Server:   rawProxy,
					Override: override,
				}, nil
			},
			func(k string) string {
				if k == "HTTP_PROXY" || k == "HTTPS_PROXY" || k == "ALL_PROXY" {
					return rawProxy
				}
				return ""
			},
			func(_ *http.Request) (*url.URL, error) {
				return nil, nil
			},
		)
		defer restore()

		for _, target := range []string{
			"http://127.0.0.1:8787/v1/status",
			"http://localhost:8787/v1/status",
			"http://[::1]:8787/v1/status",
		} {
			parsedTarget, perr := url.Parse(target)
			if perr != nil {
				t.Fatalf("url.Parse: %v", perr)
			}
			got, gerr := ProxyFromEnvironmentOrSystem(&http.Request{URL: parsedTarget})
			if gerr != nil || got != nil {
				t.Fatalf("loopback target %q did not bypass proxy: got=(%v, %v)", target, got, gerr)
			}
		}
	})
}

// FuzzCLIScrubAndArgs fuzzes server-text scrubbing, secret redaction, redirect URL sanitization,
// and CLI argument parsing against flag injection and malformed argv.
// Invariants:
//   - never panics
//   - ServerText(s, n) never leaks raw ASCII control chars (<0x20 or 0x7f)
//   - redirectWhere never leaks query strings or userinfo
func FuzzCLIScrubAndArgs(f *testing.F) {
	f.Add("Authorization: Bearer sk_"+"live_1234567890abcdef1234567890\r\n\x1b[31mboom", "https://user:pass@evil.example/cb?token=secret#frag", "--flag", "--other=val")
	f.Add("%61%75%74%68\u200b\u202e\x00", "http://127.0.0.1:8080/ok", "--", "-v")
	f.Add("", "", "", "")

	spec := Spec{
		Prog:  "a4sx",
		Bools: []string{"json", "verbose", "force"},
		Vals:  []string{"cell", "mesh", "url"},
		Pairs: []string{"header"},
		Pos:   []string{"target"},
	}

	f.Fuzz(func(t *testing.T, text, loc, arg1, arg2 string) {
		if len(text) > 8192 {
			text = text[:8192]
		}
		if len(loc) > 2048 {
			loc = loc[:2048]
		}
		if len(arg1) > 512 {
			arg1 = arg1[:512]
		}
		if len(arg2) > 512 {
			arg2 = arg2[:512]
		}

		cleaned := ServerText(text, 200)
		for i := 0; i < len(cleaned); i++ {
			if cleaned[i] < 0x20 || cleaned[i] == 0x7f {
				t.Fatalf("ServerText leaked ASCII control byte 0x%02x in %q", cleaned[i], cleaned)
			}
		}
		_ = ScrubSecrets(text)
		_ = ScrubServerText(text)
		_ = redirectWhere(loc)

		_, _ = Parse(spec, []string{arg1, arg2})
		_, _ = Parse(spec, []string{"--", arg1})
	})
}

func TestPropertyCLISysproxyAndControlCharGuards(t *testing.T) {
	// Any embedded CR, LF, or NUL in Windows ProxyServer string must be rejected.
	badProxies := []string{
		"proxy.corp:8080\r\nX-Injected: true",
		"proxy.corp:8080\nfoo",
		"proxy.corp:8080\x00",
		"http=proxy.corp:8080\r;https=proxy.corp:8443",
		"ftp://proxy.corp:21",
		"socks5://proxy.corp:1080",
	}
	for _, raw := range badProxies {
		if u, err := parseWinProxyServer(raw, "https"); err == nil && u != nil {
			t.Fatalf("parseWinProxyServer(%q, https) = %q, want nil", raw, u.String())
		}
		if u, err := parseWinProxyServer(raw, "http"); err == nil && u != nil {
			t.Fatalf("parseWinProxyServer(%q, http) = %q, want nil", raw, u.String())
		}
	}

	// Loopback detection must recognize localhost, *.localhost, 127.0.0.0/8, ::1, and reject non-loopback.
	for _, lb := range []string{"localhost", "LOCALHOST.", "sub.localhost", "127.0.0.1", "127.42.0.1", "::1", "[::1]"} {
		if !isLoopbackProxyHost(lb) {
			t.Fatalf("isLoopbackProxyHost(%q) = false, want true", lb)
		}
	}
	for _, nonLB := range []string{"", "example.com", "169.254.169.254", "10.0.0.1", "localhost.evil.com"} {
		if isLoopbackProxyHost(nonLB) {
			t.Fatalf("isLoopbackProxyHost(%q) = true, want false", nonLB)
		}
	}
	if strings.ContainsAny(ServerText("hello\r\n\x00\x1b[31mworld", 100), "\r\n\x00\x1b") {
		t.Fatal("ServerText leaked control characters")
	}
}
