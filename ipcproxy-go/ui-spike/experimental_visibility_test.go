package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestExperimentalUpdatesRowHiddenByDefaultAndInSearch(t *testing.T) {
	htmlBytes, err := os.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	html := string(htmlBytes)
	if !strings.Contains(html, `id="setting-experimental-updates-row" hidden`) {
		t.Fatal("experimental versions row must start hidden in assets/index.html")
	}

	jsBytes, err := os.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(jsBytes)
	for _, needle := range []string{
		`call("ExperimentalUpdatesVisible")`,
		`let expUpdatesRowVisible = false;`,
		`if (r.id === "setting-experimental-updates-row" && !expUpdatesRowVisible)`,
	} {
		if !strings.Contains(js, needle) {
			t.Errorf("assets/app.js missing %q", needle)
		}
	}
}

func TestExperimentalUpdatesVisibleBehavior(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	trustKey := release.TrustKey{
		KeyID: "test-key",
		Kty:   "RSA",
		Alg:   "RS256",
		N:     base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
		E:     base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes()),
		Role:  "primary",
		Test:  true,
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	sign := func(domain string, raw []byte) []byte {
		h := sha256.New()
		h.Write([]byte(domain))
		h.Write(raw)
		sig, sErr := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h.Sum(nil))
		if sErr != nil {
			t.Fatal(sErr)
		}
		return release.EncodeSig(sig)
	}
	shaHex := func(b []byte) string {
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}

	const cliVer = "1.2.3"
	relRaw, _ := json.Marshal(map[string]any{
		"alg":           "RS256",
		"files":         map[string]string{"amdx.py": strings.Repeat("a", 64), "ipc_proxy.py": strings.Repeat("b", 64)},
		"ipc_proxy_sha": strings.Repeat("b", 64),
		"issued_at":     "2026-12-20T12:00:00Z",
		"key_id":        trustKey.KeyID,
		"version":       cliVer,
	})
	relSig := sign(release.ReleaseSigDomain, relRaw)

	makeDesk := func(appVer string) []byte {
		body := []byte("PK\x03\x04 test")
		raw, _ := json.Marshal(map[string]any{
			"alg":                     "RS256",
			"app_version":             appVer,
			"artifacts":               map[string]any{"windows-x64": map[string]any{"sha256": shaHex(body), "size": len(body), "url_path": "/cli/" + cliVer + "/a4sx-desktop-" + cliVer + "-windows-x64.zip"}},
			"issued_at":               "2026-12-20T12:00:00Z",
			"key_id":                  trustKey.KeyID,
			"release_manifest_sha256": shaHex(relRaw),
			"schema_version":          2,
			"version":                 cliVer,
		})
		return raw
	}
	stableDesk := makeDesk("0.2.0")
	stableSig := sign(release.DesktopSigDomain, stableDesk)
	expDesk := makeDesk("0.3.0-exp.1")
	expSig := sign(release.DesktopExperimentalSigDomain, expDesk)
	expWrongSig := sign(release.DesktopSigDomain, expDesk)

	newTestUI := func(t *testing.T, handler func(w http.ResponseWriter, r *http.Request), prefOn bool) *UI {
		t.Helper()
		mux := http.NewServeMux()
		mux.HandleFunc("/cli/version", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
		})
		mux.HandleFunc("/cli/"+cliVer+"/release.json", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(relRaw)
		})
		mux.HandleFunc("/cli/"+cliVer+"/release.json.sig", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(relSig)
		})
		mux.HandleFunc("/cli/"+cliVer+"/desktop.json", handler)
		mux.HandleFunc("/cli/"+cliVer+"/desktop.json.sig", handler)
		srv := httptest.NewTLSServer(mux)
		t.Cleanup(srv.Close)
		u, _ := url.Parse(srv.URL)

		ui := newUI(status.Amdx{}, nil, false)
		ui.prefsDir = t.TempDir()
		ui.desktopUpdater = &status.DesktopUpdater{
			AppVersionFn: func() string { return "0.1.8" },
			BaseURL:      srv.URL,
			AllowedHosts: []string{u.Host},
			TrustKeys:    []release.TrustKey{trustKey},
			HTTPClient:   srv.Client(),
			Now:          func() time.Time { return now },
		}
		if prefOn {
			ui.SetExperimentalUpdates(true)
		}
		return ui
	}

	t.Run("hidden_with_todays_server_ordinary_list", func(t *testing.T) {
		ui := newTestUI(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write(stableSig)
				return
			}
			_, _ = w.Write(stableDesk)
		}, false)
		if ui.ExperimentalUpdatesVisible() {
			t.Fatal("row must stay hidden when server returns ordinary list")
		}
	})

	t.Run("hidden_with_404", func(t *testing.T) {
		ui := newTestUI(t, func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}, false)
		if ui.ExperimentalUpdatesVisible() {
			t.Fatal("row must stay hidden on 404")
		}
	})

	t.Run("hidden_with_wrongly_signed_list", func(t *testing.T) {
		ui := newTestUI(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write(expWrongSig)
				return
			}
			_, _ = w.Write(expDesk)
		}, false)
		if ui.ExperimentalUpdatesVisible() {
			t.Fatal("row must stay hidden when experimental list has wrong signature domain")
		}
	})

	t.Run("visible_with_valid_experimental_list", func(t *testing.T) {
		if !release.TestKeysAllowed() {
			t.Skip("requires -tags a4sx_testkeys to verify signed test fixture manifest")
		}
		ui := newTestUI(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write(expSig)
				return
			}
			_, _ = w.Write(expDesk)
		}, false)
		if !ui.ExperimentalUpdatesVisible() {
			t.Fatal("row must be visible when server serves a valid experimental list")
		}
	})

	t.Run("visible_with_switch_on_and_no_list", func(t *testing.T) {
		ui := newTestUI(t, func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}, true)
		if !ui.ExperimentalUpdatesVisible() {
			t.Fatal("row must always be visible when switch is ON so user can turn it off")
		}
	})
}
