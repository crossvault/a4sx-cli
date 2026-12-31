//go:build a4sx_testkeys

package status

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

// Build-time variables stamped via -ldflags ONLY when compiled with `-tags a4sx_testkeys`
// for isolated E2E trials against a local signed desktop release feed. These symbols are
// completely excluded from production builds (!a4sx_testkeys).
//
// Values for TestDesktopTrustKeyJSON and TestDesktopCACertPEM may be passed either verbatim
// or prefixed with "base64:" to simplify cross-platform shell quoting. Alternatively,
// TestDesktopTrustKeyPath and TestDesktopCAPath may point to local files (used only in
// `-tags a4sx_testkeys` builds so E2E trials never need to modify system keychains).
var (
	TestDesktopFeedURL      = ""
	TestDesktopFeedHost     = ""
	TestDesktopTrustKeyJSON = ""
	TestDesktopTrustKeyPath = ""
	TestDesktopCACertPEM    = ""
	TestDesktopCAPath       = ""
)

func decodeBuildVar(raw string) []byte {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, "base64:") {
		b64 := strings.TrimSpace(strings.TrimPrefix(s, "base64:"))
		if dec, err := base64.StdEncoding.DecodeString(b64); err == nil {
			return dec
		}
		if dec, err := base64.RawStdEncoding.DecodeString(b64); err == nil {
			return dec
		}
		return nil
	}
	return []byte(s)
}

func defaultDesktopFeedConfig() desktopFeedConfig {
	base := strings.TrimSpace(TestDesktopFeedURL)
	if base == "" {
		return desktopFeedConfig{
			baseURL:      DefaultDownloadPageURL,
			allowedHosts: install.DefaultDesktopReleaseHosts(),
		}
	}
	hosts := install.DefaultDesktopReleaseHosts()
	if h := strings.TrimSpace(TestDesktopFeedHost); h != "" {
		hosts = append(hosts, h)
	}
	if u, err := url.Parse(strings.TrimRight(base, "/")); err == nil && strings.EqualFold(u.Scheme, "https") && u.Host != "" {
		hosts = append(hosts, u.Host)
	}
	return desktopFeedConfig{
		baseURL:      base,
		allowedHosts: hosts,
	}
}

func desktopTrustKeysFromBuild() []release.TrustKey {
	raw := decodeBuildVar(TestDesktopTrustKeyJSON)
	if len(raw) == 0 && strings.TrimSpace(TestDesktopTrustKeyPath) != "" {
		if b, err := os.ReadFile(strings.TrimSpace(TestDesktopTrustKeyPath)); err == nil {
			raw = b
		}
	}
	if len(raw) == 0 {
		return nil
	}
	type jwkEntry struct {
		KeyID string `json:"key_id"`
		Kty   string `json:"kty"`
		Alg   string `json:"alg"`
		N     string `json:"n"`
		E     string `json:"e"`
		Role  string `json:"role"`
		Test  bool   `json:"test"`
	}
	toTrustKey := func(e jwkEntry) release.TrustKey {
		role := e.Role
		if role == "" {
			role = "primary"
		}
		return release.TrustKey{
			KeyID: e.KeyID,
			Kty:   e.Kty,
			Alg:   e.Alg,
			N:     e.N,
			E:     e.E,
			Role:  role,
			Test:  e.Test,
		}
	}
	var many []jwkEntry
	if err := json.Unmarshal(raw, &many); err == nil && len(many) > 0 {
		out := make([]release.TrustKey, 0, len(many))
		for _, e := range many {
			out = append(out, toTrustKey(e))
		}
		return out
	}
	var one jwkEntry
	if err := json.Unmarshal(raw, &one); err == nil && one.KeyID != "" {
		return []release.TrustKey{toTrustKey(one)}
	}
	return nil
}

func desktopHTTPClientFromBuild() *http.Client {
	pemBytes := decodeBuildVar(TestDesktopCACertPEM)
	if len(pemBytes) == 0 && strings.TrimSpace(TestDesktopCAPath) != "" {
		if b, err := os.ReadFile(strings.TrimSpace(TestDesktopCAPath)); err == nil {
			pemBytes = b
		}
	}
	if len(pemBytes) == 0 {
		return nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil
	}
	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	tr.TLSClientConfig.RootCAs = pool
	return &http.Client{Transport: tr}
}

// IsTestBuild returns true ONLY when explicitly compiled with -tags a4sx_testkeys.
func IsTestBuild() bool {
	return true
}
