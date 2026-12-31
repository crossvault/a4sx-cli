package mesh

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// FuzzMeshAddressValidation fuzzes mesh peer address filters, loopback/SSRF guards,
// and registry origin URL validation.
// Invariants:
//   - never panics
//   - Dialable/SiteAddrOK reject ports outside [1024, 65535]
//   - When allowLoopback==false, Dialable and SiteAddrOK reject loopback, mapped loopback,
//     link-local, metadata, multicast, and unspecified addresses
//   - NewRegistryClient never accepts non-loopback http://, non-http(s) schemes, userinfo,
//     query strings, fragments, or non-root paths
func FuzzMeshAddressValidation(f *testing.F) {
	seeds := []struct {
		addr   string
		port   int
		origin string
	}{
		{"127.0.0.1", 8443, "http://127.0.0.1:8080"},
		{"::1", 8443, "http://[::1]:8080"},
		{"::ffff:127.0.0.1", 8443, "https://registry.example.com"},
		{"169.254.169.254", 8443, "http://169.254.169.254"},
		{"fd00:ec2::254", 8443, "http://example.com"},
		{"0.0.0.0", 8443, "file:///etc/passwd"},
		{"224.0.0.1", 8443, "https://user:pass@example.com"},
		{"192.0.2.1", 80, "https://example.com/path?x=1#frag"},
		{"192.0.2.1", 70000, "https://example.com\r\nX-Inject: 1"},
		{"2001:db8::1", 4433, "javascript:alert(1)"},
		{"fe80::1%eth0", 8443, ""},
	}
	for _, s := range seeds {
		f.Add(s.addr, s.port, s.origin)
	}

	metaV4 := netip.MustParsePrefix("169.254.0.0/16")
	metaV6 := netip.MustParsePrefix("fd00:ec2::/32")

	f.Fuzz(func(t *testing.T, addr string, port int, origin string) {
		if len(addr) > 512 {
			addr = addr[:512]
		}
		if len(origin) > 1024 {
			origin = origin[:1024]
		}

		// Port bounds must always be enforced.
		dNoLB := Dialable(addr, port, false)
		dLB := Dialable(addr, port, true)
		sNoLB := SiteAddrOK(addr, port, false)
		sLB := SiteAddrOK(addr, port, true)

		if (port < 1024 || port > 65535) && (dNoLB || dLB || sNoLB || sLB) {
			t.Fatalf("accepted out-of-range port %d for addr %q", port, addr)
		}

		// When allowLoopback==false, SSRF-sensitive ranges must never pass.
		if dNoLB || sNoLB {
			forms, ok := addrForms(addr)
			if !ok {
				t.Fatalf("Dialable/SiteAddrOK accepted unparseable addr %q", addr)
			}
			for _, ip := range forms {
				if pyIsLoopback(ip) || pyIsLinkLocal(ip) || pyIsMulticast(ip) || pyIsUnspecified(ip) ||
					metaV4.Contains(ip) || metaV6.Contains(ip) {
					t.Fatalf("allowLoopback=false accepted forbidden IP %s (from %q)", ip, addr)
				}
			}
		}

		// Mapped IPv4-in-IPv6 loopback must never pass even with allowLoopback=true.
		if parsed, err := netip.ParseAddr(strings.TrimSpace(addr)); err == nil && parsed.Is4In6() {
			if v4, ok := embeddedV4(parsed); ok && pyIsLoopback(v4) && (dLB || sLB) {
				t.Fatalf("mapped loopback %q accepted with allowLoopback=true", addr)
			}
		}

		_ = AcceptNetwork(addr)
		_ = isLoopbackHost(addr)

		// Registry origin URL validation invariants.
		rc, err := NewRegistryClient(origin, "")
		if err == nil {
			u, uerr := url.Parse(rc.Origin)
			if uerr != nil {
				t.Fatalf("NewRegistryClient returned unparseable origin %q: %v", rc.Origin, uerr)
			}
			if u.Scheme != "https" && u.Scheme != "http" {
				t.Fatalf("NewRegistryClient accepted scheme %q", u.Scheme)
			}
			if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
				t.Fatalf("NewRegistryClient accepted non-loopback http origin %q", rc.Origin)
			}
			if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				t.Fatalf("NewRegistryClient accepted user/query/fragment in %q", rc.Origin)
			}
			if strings.ContainsAny(rc.Origin, "\r\n\x00") {
				t.Fatalf("NewRegistryClient accepted control char in %q", rc.Origin)
			}
		}
	})
}

func makeTestRSAJWKS(tb testing.TB) map[string]any {
	tb.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("rsa.GenerateKey: %v", err)
	}
	n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
	return map[string]any{
		"keys": []any{
			map[string]any{
				"kty": "RSA",
				"kid": "k1",
				"alg": "RS256",
				"use": "sig",
				"n":   n,
				"e":   e,
			},
		},
	}
}

// FuzzMeshVerifyAndPolicy fuzzes JWS verification, revocation list parsing, strict JSON
// object decoding, SPKI parsing, access rule parsing, launch mode parsing, and PeerHex IDs.
// Invariants:
//   - never panics
//   - arbitrary untrusted JWS tokens never verify against a fresh RSA-2048 JWKS
//   - PeerHex only accepts valid hex peer identifiers (no path/control chars)
func FuzzMeshVerifyAndPolicy(f *testing.F) {
	f.Add("eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiYTRzeC1jZXJ0K2p3dCJ9.e30.AAAA", `{"version":1,"rules":[]}`, "ins_0123456789abcdef0123456789abcdef", "unattended")
	f.Add("a.b.c", `{"a":"\ud800"}`, "../bad", "attended")
	f.Add("", `[]`, "", "")
	f.Add("...", `{broken`, "ins_ZZZZ", "mode\r\n")

	jwks := makeTestRSAJWKS(f)

	f.Fuzz(func(t *testing.T, token, rawJSON, peerID, launchMode string) {
		if len(token) > 32*1024 {
			token = token[:32*1024]
		}
		if len(rawJSON) > 64*1024 {
			rawJSON = rawJSON[:64*1024]
		}
		if len(peerID) > 256 {
			peerID = peerID[:256]
		}
		if len(launchMode) > 256 {
			launchMode = launchMode[:256]
		}

		// Untrusted fuzzed JWS must never verify against our fresh ephemeral RSA-2048 key.
		if _, err := VerifyJWS(token, "a4sx-cert+jwt", jwks, "https://registry.example", 1700000000, 3600, nil, 0); err == nil {
			t.Fatalf("arbitrary fuzzed JWS unexpectedly verified: %q", token)
		}
		if _, err := VerifyRevocationList(token, jwks, "https://registry.example", "msh_test", nil, 1700000000, nil); err == nil {
			t.Fatalf("arbitrary fuzzed revocation list unexpectedly verified: %q", token)
		}

		_, _ = B64UDecode(token)
		_, _ = Ed25519RawFromSPKI([]byte(token))
		_, _ = AidFromSPKI([]byte(token))
		_ = hasLoneSurrogate([]byte(rawJSON))
		if obj, err := jsonObjStrict([]byte(rawJSON)); err == nil && obj != nil {
			_, _ = ParseAccessRules(obj, "ins_0123456789abcdef0123456789abcdef")
		}
		_, _ = ParseLaunchMode(launchMode)

		if hx, ok := PeerHex(peerID); ok {
			if len(hx) == 0 || strings.ContainsAny(hx, "/\\ \t\r\n\x00") {
				t.Fatalf("PeerHex(%q) returned unsafe hex %q", peerID, hx)
			}
			for i := 0; i < len(hx); i++ {
				c := hx[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					t.Fatalf("PeerHex(%q) returned non-lowercase-hex %q", peerID, hx)
				}
			}
		}
	})
}

func TestPropertyMeshAddressSSRFAndLoopbackGuards(t *testing.T) {
	forbidden := []string{
		"127.0.0.1",
		"127.0.0.2",
		"127.255.255.254",
		"::1",
		"::ffff:127.0.0.1",
		"169.254.169.254",
		"169.254.0.1",
		"fe80::1",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"ff02::1",
		"fd00:ec2::254",
	}
	for _, ip := range forbidden {
		if Dialable(ip, 8443, false) {
			t.Fatalf("Dialable(%q, 8443, false) = true, want false", ip)
		}
		if SiteAddrOK(ip, 8443, false) {
			t.Fatalf("SiteAddrOK(%q, 8443, false) = true, want false", ip)
		}
	}

	// Mapped IPv4-in-IPv6 loopback must remain blocked even with allowLoopback=true.
	if Dialable("::ffff:127.0.0.1", 8443, true) {
		t.Fatal("Dialable(::ffff:127.0.0.1, 8443, true) must be false")
	}

	badOrigins := []string{
		"http://example.com",
		"http://169.254.169.254",
		"file:///etc/passwd",
		"gopher://127.0.0.1:8080",
		"https://user:pass@example.com",
		"https://example.com/api",
		"https://example.com?a=1",
		"https://example.com#frag",
		"https://example.com\r\nX-Test: 1",
		"",
	}
	for _, orig := range badOrigins {
		if _, err := NewRegistryClient(orig, ""); err == nil {
			t.Fatalf("NewRegistryClient(%q) succeeded, want error", orig)
		}
	}
}
