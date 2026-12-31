package localapi

import (
	"net/netip"
	"strings"
	"testing"
	"unicode"
)

// FuzzLocalAPIURLAndHeaders fuzzes local API upstream URL/CIDR validation, fleet host matching,
// header filtering, child environment secret scrubbing, and upstream error text sanitization.
// Invariants:
//   - never panics
//   - CheckUpstream only accepts http or https, and rejects plain http to public non-loopback/non-RFC1918 hosts
//   - ChildEnv never leaks ANTHROPIC_API_KEY, POLARIS_*, AMDX_*, or any var containing upstreamKey
//   - CleanText returns only printable runes and respects maxRunes
func FuzzLocalAPIURLAndHeaders(f *testing.F) {
	f.Add("https://api.anthropic.com/v1", "anthropic", "sk-ant-secret-123456", `{"error":{"message":"bad key Bearer sk-secret"}}`, "X-Fleet-Operator", "alice")
	f.Add("http://127.0.0.1:8078", "fleet", "tok-99999999", `{"error":"plain error\x00\x1b[31m"}`, "x-title", "app")
	f.Add("http://10.0.0.5:8080/api/", "openrouter", "key-abcdef12", "not json", "HTTP-Referer", "https://x")
	f.Add("http://8.8.8.8/v1", "", "secret-xyz", "", "Authorization", "Bearer xxx")
	f.Add("http://169.254.169.254/latest", "fleet", "sec", "", "Connection", "close")
	f.Add("file:///etc/passwd", "anthropic", "sec", "", "", "")
	f.Add("http://[::1]:8078", "fleet", "sec", "", "Content-Type", "application/json")

	f.Fuzz(func(t *testing.T, rawURL, kind, upstreamKey, errBody, hdrName, hdrVal string) {
		if len(rawURL) > 1024 {
			rawURL = rawURL[:1024]
		}
		if len(kind) > 64 {
			kind = kind[:64]
		}
		if len(upstreamKey) > 128 {
			upstreamKey = upstreamKey[:128]
		}
		if len(errBody) > 4096 {
			errBody = errBody[:4096]
		}
		if len(hdrName) > 128 {
			hdrName = hdrName[:128]
		}
		if len(hdrVal) > 512 {
			hdrVal = hdrVal[:512]
		}

		// 1. URL / CIDR / Origin invariants
		_ = OriginOf(rawURL)
		shown := ShownURL(rawURL)
		if shown == "" {
			t.Fatalf("ShownURL(%q) returned empty string", rawURL)
		}

		scheme, host, port, _, err := CheckUpstream(rawURL)
		if err == nil {
			if scheme != "http" && scheme != "https" {
				t.Fatalf("CheckUpstream(%q) accepted scheme %q", rawURL, scheme)
			}
			if port < 1 || port > 65535 {
				t.Fatalf("CheckUpstream(%q) accepted invalid port %d", rawURL, port)
			}
			if scheme == "http" && host != "localhost" && !isPrivateOrLoopbackIP(host) {
				t.Fatalf("CheckUpstream(%q) accepted plain http to public host %q", rawURL, host)
			}
			// Explicitly check link-local/metadata IPv4 is never accepted over plain HTTP
			if scheme == "http" {
				if ip, perr := netip.ParseAddr(host); perr == nil && ip.IsLinkLocalUnicast() {
					t.Fatalf("CheckUpstream(%q) accepted plain http to link-local IP %s", rawURL, ip)
				}
			}
		}

		_ = FleetHostOK(rawURL, []string{"https://trusted.example.com", "10.0.0.1:8078"})
		_ = PathOK(rawURL)

		// 2. KindHeaders invariant: anthropic/openrouter must strip x-fleet-* headers
		kh := KindHeaders(kind, []Header{{Name: hdrName, Value: hdrVal}, {Name: "X-Fleet-Operator", Value: "op"}})
		if kind == "anthropic" || kind == "openrouter" {
			for _, h := range kh {
				if strings.HasPrefix(strings.ToLower(h.Name), "x-fleet-") {
					t.Fatalf("KindHeaders(%q) leaked fleet header %q", kind, h.Name)
				}
			}
		}
		_ = OutAuth(kind, upstreamKey, true)

		// 3. ChildEnv scrubbing invariants (both Unix and Windows modes)
		if len(upstreamKey) >= 6 {
			env := map[string]string{
				"PATH":                "/usr/bin",
				"ANTHROPIC_API_KEY":   upstreamKey,
				"POLARIS_TOKEN":       "legacy",
				"AMDX_SECRET":         "legacy2",
				"CUSTOM_LEAK_CARRIER": "prefix-" + upstreamKey + "-suffix",
			}
			for _, isWin := range []bool{false, true} {
				child := childEnvWithOS(env, 18080, "local-secret", upstreamKey, isWin)
				if _, has := child["ANTHROPIC_API_KEY"]; has {
					t.Fatalf("childEnvWithOS(isWin=%v) leaked ANTHROPIC_API_KEY", isWin)
				}
				if _, has := child["POLARIS_TOKEN"]; has {
					t.Fatalf("childEnvWithOS(isWin=%v) leaked POLARIS_TOKEN", isWin)
				}
				if _, has := child["AMDX_SECRET"]; has {
					t.Fatalf("childEnvWithOS(isWin=%v) leaked AMDX_SECRET", isWin)
				}
				if _, has := child["CUSTOM_LEAK_CARRIER"]; has {
					t.Fatalf("childEnvWithOS(isWin=%v) leaked CUSTOM_LEAK_CARRIER containing upstreamKey", isWin)
				}
			}
		}

		// 4. CleanText & UpstreamSaid invariants
		cleaned := CleanText(errBody, 64)
		runes := 0
		for _, r := range cleaned {
			if !unicode.IsPrint(r) {
				t.Fatalf("CleanText returned non-printable rune %U", r)
			}
			runes++
		}
		if runes > 64 {
			t.Fatalf("CleanText exceeded maxRunes=64: got %d", runes)
		}
		_ = UpstreamSaid(502, []byte(errBody))
	})
}
