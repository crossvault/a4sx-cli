package install

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func TestNormalizeDesktopChannel(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantQ   string
		wantErr bool
	}{
		{"", DesktopChannelStable, "", false},
		{"stable", DesktopChannelStable, "", false},
		{"experimental", DesktopChannelExperimental, "?channel=experimental", false},
		{"beta", "", "", true},
		{"canary", "", "", true},
		{"STABLE", "", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeDesktopChannel(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeDesktopChannel(%q) expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeDesktopChannel(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("NormalizeDesktopChannel(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if q := DesktopChannelQuery(got); q != tc.wantQ {
			t.Errorf("DesktopChannelQuery(%q) = %q, want %q", got, q, tc.wantQ)
		}
	}
}

func TestFetchAndVerifyDesktopUpdateChannelSelectionAndSignature(t *testing.T) {
	fx := newDesktopTestFixture(t)
	fx.withEphemeralDesktopVerify(t)

	otherPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	otherFx := &desktopTestFixture{priv: otherPriv, trustKey: fx.trustKey, now: fx.now}

	const cliVer = "1.2.3"
	stableZip := []byte("PK\x03\x04 stable-bundle-bytes")
	expZip := []byte("PK\x03\x04 experimental-bundle-bytes")
	stableName := "a4sx-desktop-1.2.3-windows-x64.zip"
	expName := "a4sx-desktop-1.2.3-exp-windows-x64.zip"

	relRaw, err := json.Marshal(map[string]any{
		"alg":           "RS256",
		"files":         map[string]string{"amdx.py": strings.Repeat("a", 64), "ipc_proxy.py": strings.Repeat("b", 64)},
		"ipc_proxy_sha": strings.Repeat("b", 64),
		"issued_at":     "2026-12-20T12:00:00Z",
		"key_id":        fx.trustKey.KeyID,
		"version":       cliVer,
	})
	if err != nil {
		t.Fatal(err)
	}
	relSig := fx.sign(t, release.ReleaseSigDomain, relRaw)

	makeDesk := func(appVer, name string, body []byte) []byte {
		raw, mErr := json.Marshal(map[string]any{
			"alg":                     "RS256",
			"app_version":             appVer,
			"artifacts":               map[string]any{"windows-x64": map[string]any{"sha256": desktopSHA256HexBytes(body), "size": len(body), "url_path": "/cli/" + cliVer + "/" + name}},
			"issued_at":               "2026-12-20T12:00:00Z",
			"key_id":                  fx.trustKey.KeyID,
			"release_manifest_sha256": desktopSHA256HexBytes(relRaw),
			"schema_version":          2,
			"version":                 cliVer,
		})
		if mErr != nil {
			t.Fatal(mErr)
		}
		return raw
	}

	stableDesk := makeDesk("0.2.0", stableName, stableZip)
	stableDeskSig := fx.sign(t, release.DesktopSigDomain, stableDesk)
	expDesk := makeDesk("0.3.0-exp.1", expName, expZip)
	expDeskSig := fx.sign(t, release.DesktopExperimentalSigDomain, expDesk)
	badExpDeskSig := otherFx.sign(t, release.DesktopExperimentalSigDomain, expDesk)

	var (
		mu             sync.Mutex
		seenURLs       []string
		serveBadSig    bool
		overrideDesk   []byte
		overrideSig    []byte
	)
	mux := http.NewServeMux()
	mux.HandleFunc(DesktopVersionPath, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
	})
	mux.HandleFunc("/cli/"+cliVer+"/release.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(relRaw)
	})
	mux.HandleFunc("/cli/"+cliVer+"/release.json.sig", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(relSig)
	})
	mux.HandleFunc("/cli/"+cliVer+"/desktop.json", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenURLs = append(seenURLs, r.URL.RequestURI())
		ov := overrideDesk
		mu.Unlock()
		if ov != nil {
			_, _ = w.Write(ov)
			return
		}
		if r.URL.Query().Get("channel") == DesktopChannelExperimental {
			_, _ = w.Write(expDesk)
			return
		}
		_, _ = w.Write(stableDesk)
	})
	mux.HandleFunc("/cli/"+cliVer+"/desktop.json.sig", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		bad := serveBadSig
		ov := overrideSig
		seenURLs = append(seenURLs, r.URL.RequestURI())
		mu.Unlock()
		if ov != nil {
			_, _ = w.Write(ov)
			return
		}
		if r.URL.Query().Get("channel") == DesktopChannelExperimental {
			if bad {
				_, _ = w.Write(badExpDeskSig)
				return
			}
			_, _ = w.Write(expDeskSig)
			return
		}
		_, _ = w.Write(stableDeskSig)
	})
	mux.HandleFunc("/cli/"+cliVer+"/"+stableName, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenURLs = append(seenURLs, r.URL.RequestURI())
		mu.Unlock()
		_, _ = w.Write(stableZip)
	})
	mux.HandleFunc("/cli/"+cliVer+"/"+expName, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenURLs = append(seenURLs, r.URL.RequestURI())
		mu.Unlock()
		_, _ = w.Write(expZip)
	})

	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	baseOpts := func(channel string) DesktopUpdateOptions {
		var keys []release.TrustKey
		if release.TestKeysAllowed() {
			keys = []release.TrustKey{fx.trustKey}
		}
		return DesktopUpdateOptions{
			BaseURL:             srv.URL,
			AllowedHosts:        []string{parsed.Host},
			InstalledAppVersion: "0.1.0",
			RequireV2:           true,
			Channel:             channel,
			GOOS:                "windows",
			GOARCH:              "amd64",
			DestDir:             filepath.Join(t.TempDir(), "stage"),
			TrustKeys:           keys,
			HTTPClient:          srv.Client(),
			Now:                 fx.now,
		}
	}

	// 1. Default (empty channel) fetches stable only, with no ?channel=.
	resStable, err := FetchAndVerifyDesktopUpdate(context.Background(), baseOpts(""))
	if err != nil {
		t.Fatalf("stable fetch failed: %v", err)
	}
	if resStable.AppVersion != "0.2.0" {
		t.Fatalf("stable AppVersion = %q, want 0.2.0", resStable.AppVersion)
	}
	mu.Lock()
	for _, u := range seenURLs {
		if strings.Contains(u, "channel=") {
			mu.Unlock()
			t.Fatalf("default stable fetch must not send channel query param: got %q", u)
		}
	}
	seenURLs = nil
	mu.Unlock()

	// 2. Experimental fetches the second signed list and artifact with ?channel=experimental.
	resExp, err := FetchAndVerifyDesktopUpdate(context.Background(), baseOpts(DesktopChannelExperimental))
	if err != nil {
		t.Fatalf("experimental fetch failed: %v", err)
	}
	if resExp.AppVersion != "0.3.0-exp.1" {
		t.Fatalf("experimental AppVersion = %q, want 0.3.0-exp.1", resExp.AppVersion)
	}
	mu.Lock()
	wantSeen := map[string]bool{
		"/cli/" + cliVer + "/desktop.json?channel=experimental":     false,
		"/cli/" + cliVer + "/desktop.json.sig?channel=experimental": false,
		"/cli/" + cliVer + "/" + expName + "?channel=experimental":  false,
	}
	for _, u := range seenURLs {
		if _, ok := wantSeen[u]; ok {
			wantSeen[u] = true
		}
	}
	seenURLs = nil
	mu.Unlock()
	for u, ok := range wantSeen {
		if !ok {
			t.Errorf("expected experimental fetch URL %q", u)
		}
	}

	// 3. Invalid signature on experimental manifest is refused and falls back to ordinary (stable).
	mu.Lock()
	serveBadSig = true
	seenURLs = nil
	mu.Unlock()
	resFallback, err := FetchAndVerifyDesktopUpdate(context.Background(), baseOpts(DesktopChannelExperimental))
	if err != nil {
		t.Fatalf("expected fallback to ordinary on bad experimental sig, got %v", err)
	}
	if resFallback.AppVersion != "0.2.0" {
		t.Fatalf("bad experimental sig must NEVER be accepted; got AppVersion=%q, want 0.2.0", resFallback.AppVersion)
	}
	mu.Lock()
	for _, u := range seenURLs {
		if strings.Contains(u, stableName+"?") {
			mu.Unlock()
			t.Fatalf("ordinary fallback artifact request must not carry query string: %q", u)
		}
	}
	// Invalid signature on the ordinary list too returns ErrBadSignature.
	overrideDesk = stableDesk
	overrideSig = badExpDeskSig
	mu.Unlock()
	if _, err := FetchAndVerifyDesktopUpdate(context.Background(), baseOpts(DesktopChannelExperimental)); err == nil || !errors.Is(err, release.ErrBadSignature) {
		t.Fatalf("expected ErrBadSignature when ordinary list also has bad sig, got %v", err)
	}
	mu.Lock()
	overrideDesk = nil
	overrideSig = nil
	mu.Unlock()

	// 4. Toggling back to stable reverts cleanly.
	resStable2, err := FetchAndVerifyDesktopUpdate(context.Background(), baseOpts(DesktopChannelStable))
	if err != nil {
		t.Fatalf("revert to stable failed: %v", err)
	}
	if resStable2.AppVersion != "0.2.0" {
		t.Fatalf("reverted AppVersion = %q, want 0.2.0", resStable2.AppVersion)
	}

	// 5. Unknown channel fails closed.
	if _, err := FetchAndVerifyDesktopUpdate(context.Background(), baseOpts("beta")); err == nil {
		t.Fatal("expected error for unknown channel")
	}

	// 6. Experimental list served as ordinary (regular/default) is refused.
	mu.Lock()
	serveBadSig = false
	overrideDesk = expDesk
	overrideSig = expDeskSig
	mu.Unlock()
	if _, err := FetchAndVerifyDesktopUpdate(context.Background(), baseOpts("")); err == nil || !errors.Is(err, release.ErrBadSignature) {
		t.Fatalf("experimental list served as ordinary: expected ErrBadSignature, got %v", err)
	}
	if _, err := FetchAndVerifyDesktopUpdate(context.Background(), baseOpts(DesktopChannelStable)); err == nil || !errors.Is(err, release.ErrBadSignature) {
		t.Fatalf("experimental list served as stable: expected ErrBadSignature, got %v", err)
	}

	// 7. Ordinary list served as experimental is refused under experimental domain and falls back to ordinary.
	mu.Lock()
	overrideDesk = stableDesk
	overrideSig = stableDeskSig
	seenURLs = nil
	mu.Unlock()
	resOrdFallback, err := FetchAndVerifyDesktopUpdate(context.Background(), baseOpts(DesktopChannelExperimental))
	if err != nil {
		t.Fatalf("ordinary list served as experimental: expected fallback to ordinary, got %v", err)
	}
	if resOrdFallback.AppVersion != "0.2.0" {
		t.Fatalf("ordinary list served as experimental: got AppVersion=%q, want 0.2.0", resOrdFallback.AppVersion)
	}
	mu.Lock()
	for _, u := range seenURLs {
		if strings.Contains(u, stableName+"?") {
			mu.Unlock()
			t.Fatalf("ordinary fallback artifact request must not carry query string: %q", u)
		}
	}
	mu.Unlock()
}
