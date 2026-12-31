package install

import (
	"context"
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

func TestFetchAndVerifyDesktopUpdateExperimentalFallback(t *testing.T) {
	fx := newDesktopTestFixture(t)
	fx.withEphemeralDesktopVerify(t)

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
	expDeskWrongDomainSig := fx.sign(t, release.DesktopSigDomain, expDesk)

	type reqRecorder struct {
		mu   sync.Mutex
		urls []string
	}
	record := func(rec *reqRecorder, r *http.Request) {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		rec.urls = append(rec.urls, r.URL.RequestURI())
	}
	newServer := func(rec *reqRecorder, handler func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, string) {
		mux := http.NewServeMux()
		mux.HandleFunc(DesktopVersionPath, func(w http.ResponseWriter, r *http.Request) {
			record(rec, r)
			_, _ = w.Write([]byte(`{"cli":"` + cliVer + `"}`))
		})
		mux.HandleFunc("/cli/"+cliVer+"/release.json", func(w http.ResponseWriter, r *http.Request) {
			record(rec, r)
			_, _ = w.Write(relRaw)
		})
		mux.HandleFunc("/cli/"+cliVer+"/release.json.sig", func(w http.ResponseWriter, r *http.Request) {
			record(rec, r)
			_, _ = w.Write(relSig)
		})
		mux.HandleFunc("/cli/"+cliVer+"/"+stableName, func(w http.ResponseWriter, r *http.Request) {
			record(rec, r)
			_, _ = w.Write(stableZip)
		})
		mux.HandleFunc("/cli/"+cliVer+"/"+expName, func(w http.ResponseWriter, r *http.Request) {
			record(rec, r)
			_, _ = w.Write(expZip)
		})
		mux.HandleFunc("/cli/"+cliVer+"/desktop.json", func(w http.ResponseWriter, r *http.Request) {
			record(rec, r)
			handler(w, r)
		})
		mux.HandleFunc("/cli/"+cliVer+"/desktop.json.sig", func(w http.ResponseWriter, r *http.Request) {
			record(rec, r)
			handler(w, r)
		})
		srv := httptest.NewTLSServer(mux)
		t.Cleanup(srv.Close)
		u, _ := url.Parse(srv.URL)
		return srv, u.Host
	}

	optsFor := func(srv *httptest.Server, host, ch string) DesktopUpdateOptions {
		return DesktopUpdateOptions{
			BaseURL:             srv.URL,
			AllowedHosts:        []string{host},
			CurrentVersion:      "1.0.0",
			InstalledAppVersion: "0.1.8",
			RequireV2:           true,
			Channel:             ch,
			GOOS:                "windows",
			GOARCH:              "amd64",
			DestDir:             filepath.Join(t.TempDir(), "stage"),
			HTTPClient:          srv.Client(),
			TrustKeys:           []release.TrustKey{fx.trustKey},
			Now:                 fx.now,
		}
	}

	// (a) server ignores ?channel=experimental query -> drops first response, fetches ordinary without query
	t.Run("a_ignores_query_falls_back_to_ordinary", func(t *testing.T) {
		var rec reqRecorder
		srv, host := newServer(&rec, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write(stableDeskSig)
				return
			}
			_, _ = w.Write(stableDesk)
		})
		opts := optsFor(srv, host, DesktopChannelExperimental)
		res, err := FetchAndVerifyDesktopUpdate(context.Background(), opts)
		if err != nil {
			t.Fatalf("expected fallback to ordinary to succeed, got %v", err)
		}
		if res.AppVersion != "0.2.0" {
			t.Fatalf("got AppVersion %q, want 0.2.0", res.AppVersion)
		}
		sawExpQuery, sawPlainDesk, sawPlainZip := false, false, false
		for _, u := range rec.urls {
			if u == "/cli/"+cliVer+"/desktop.json?channel=experimental" {
				sawExpQuery = true
			}
			if u == "/cli/"+cliVer+"/desktop.json" {
				sawPlainDesk = true
			}
			if u == "/cli/"+cliVer+"/"+stableName {
				sawPlainZip = true
			}
			if strings.Contains(u, stableName+"?") {
				t.Fatalf("ordinary artifact request must not carry query string: %s", u)
			}
		}
		if !sawExpQuery || !sawPlainDesk || !sawPlainZip {
			t.Fatalf("expected exp query + plain desktop.json + plain zip, got %v", rec.urls)
		}
	})

	// (b) server returns 404 on ?channel=experimental -> falls back to ordinary without query
	t.Run("b_404_falls_back_to_ordinary", func(t *testing.T) {
		var rec reqRecorder
		srv, host := newServer(&rec, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("channel") == "experimental" {
				http.NotFound(w, r)
				return
			}
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write(stableDeskSig)
				return
			}
			_, _ = w.Write(stableDesk)
		})
		opts := optsFor(srv, host, DesktopChannelExperimental)
		res, err := FetchAndVerifyDesktopUpdate(context.Background(), opts)
		if err != nil {
			t.Fatalf("expected fallback after 404 to succeed, got %v", err)
		}
		if res.AppVersion != "0.2.0" {
			t.Fatalf("got AppVersion %q, want 0.2.0", res.AppVersion)
		}
		for _, u := range rec.urls {
			if strings.Contains(u, stableName+"?") {
				t.Fatalf("ordinary artifact request must not carry query string: %s", u)
			}
		}
	})

	// (c) valid experimental list -> accepts experimental list and fetches experimental artifact with query
	t.Run("c_valid_experimental_list", func(t *testing.T) {
		var rec reqRecorder
		srv, host := newServer(&rec, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("channel") == "experimental" {
				if strings.HasSuffix(r.URL.Path, ".sig") {
					_, _ = w.Write(expDeskSig)
					return
				}
				_, _ = w.Write(expDesk)
				return
			}
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write(stableDeskSig)
				return
			}
			_, _ = w.Write(stableDesk)
		})
		opts := optsFor(srv, host, DesktopChannelExperimental)
		res, err := FetchAndVerifyDesktopUpdate(context.Background(), opts)
		if err != nil {
			t.Fatalf("expected valid experimental update to succeed, got %v", err)
		}
		if res.AppVersion != "0.3.0-exp.1" {
			t.Fatalf("got AppVersion %q, want 0.3.0-exp.1", res.AppVersion)
		}
		sawExpZip := false
		for _, u := range rec.urls {
			if u == "/cli/"+cliVer+"/"+expName+"?channel=experimental" {
				sawExpZip = true
			}
		}
		if !sawExpZip {
			t.Fatalf("expected experimental artifact download with query, got %v", rec.urls)
		}
	})

	// (d) experimental list signed under ordinary domain -> refused as experimental, falls back to fresh ordinary request
	t.Run("d_exp_signed_under_ordinary_domain_refused", func(t *testing.T) {
		var rec reqRecorder
		srv, host := newServer(&rec, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("channel") == "experimental" {
				if strings.HasSuffix(r.URL.Path, ".sig") {
					_, _ = w.Write(expDeskWrongDomainSig)
					return
				}
				_, _ = w.Write(expDesk)
				return
			}
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write(stableDeskSig)
				return
			}
			_, _ = w.Write(stableDesk)
		})
		opts := optsFor(srv, host, DesktopChannelExperimental)
		res, err := FetchAndVerifyDesktopUpdate(context.Background(), opts)
		if err != nil {
			t.Fatalf("expected fallback to ordinary after wrong-domain exp sig, got %v", err)
		}
		if res.AppVersion != "0.2.0" {
			t.Fatalf("wrong-domain experimental list must NEVER be accepted; got %q, want 0.2.0", res.AppVersion)
		}
	})

	// (e) broken ordinary list -> returns error
	t.Run("e_broken_ordinary_list_errors", func(t *testing.T) {
		var rec reqRecorder
		srv, host := newServer(&rec, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("channel") == "experimental" {
				http.NotFound(w, r)
				return
			}
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write([]byte("not-a-valid-sig"))
				return
			}
			_, _ = w.Write(stableDesk)
		})
		opts := optsFor(srv, host, DesktopChannelExperimental)
		if _, err := FetchAndVerifyDesktopUpdate(context.Background(), opts); err == nil {
			t.Fatal("expected error when both experimental (404) and ordinary (bad sig) fail")
		}
	})

	// (f) switch OFF -> ordinary check sends no query at all
	t.Run("f_switch_off_sends_no_query", func(t *testing.T) {
		var rec reqRecorder
		srv, host := newServer(&rec, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write(stableDeskSig)
				return
			}
			_, _ = w.Write(stableDesk)
		})
		opts := optsFor(srv, host, DesktopChannelStable)
		res, err := FetchAndVerifyDesktopUpdate(context.Background(), opts)
		if err != nil {
			t.Fatalf("unexpected error with switch off: %v", err)
		}
		if res.AppVersion != "0.2.0" {
			t.Fatalf("got AppVersion %q, want 0.2.0", res.AppVersion)
		}
		for _, u := range rec.urls {
			if strings.Contains(u, "?") {
				t.Fatalf("switch OFF ordinary check must send NO query string, saw %s", u)
			}
		}
	})

	// (g) expired experimental list (issued_at in the past / past manifest expiry) -> drops exp bytes and falls back to ordinary
	t.Run("g_expired_experimental_list_falls_back_to_ordinary", func(t *testing.T) {
		expiredExpDesk, mErr := json.Marshal(map[string]any{
			"alg":                     "RS256",
			"app_version":             "0.3.0-exp.1",
			"artifacts":               map[string]any{"windows-x64": map[string]any{"sha256": desktopSHA256HexBytes(expZip), "size": len(expZip), "url_path": "/cli/" + cliVer + "/" + expName}},
			"issued_at":               "2025-01-01T00:00:00Z",
			"expires_at":              "2025-01-08T00:00:00Z",
			"key_id":                  fx.trustKey.KeyID,
			"release_manifest_sha256": desktopSHA256HexBytes(relRaw),
			"schema_version":          2,
			"version":                 cliVer,
		})
		if mErr != nil {
			t.Fatal(mErr)
		}
		expiredExpDeskSig := fx.sign(t, release.DesktopExperimentalSigDomain, expiredExpDesk)

		var rec reqRecorder
		srv, host := newServer(&rec, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("channel") == "experimental" {
				if strings.HasSuffix(r.URL.Path, ".sig") {
					_, _ = w.Write(expiredExpDeskSig)
					return
				}
				_, _ = w.Write(expiredExpDesk)
				return
			}
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write(stableDeskSig)
				return
			}
			_, _ = w.Write(stableDesk)
		})
		opts := optsFor(srv, host, DesktopChannelExperimental)
		res, err := FetchAndVerifyDesktopUpdate(context.Background(), opts)
		if err != nil {
			t.Fatalf("expected fallback to ordinary after expired experimental list, got %v", err)
		}
		if res.AppVersion != "0.2.0" {
			t.Fatalf("expired experimental list must NEVER be accepted; got %q, want 0.2.0", res.AppVersion)
		}
		for _, u := range rec.urls {
			if strings.Contains(u, stableName+"?") {
				t.Fatalf("ordinary artifact request must not carry query string: %s", u)
			}
		}
	})

	// (h) experimental list bound to another release -> drops exp bytes and falls back to ordinary
	t.Run("h_exp_bound_to_other_release_falls_back_to_ordinary", func(t *testing.T) {
		otherRelDesk, mErr := json.Marshal(map[string]any{
			"alg":                     "RS256",
			"app_version":             "0.3.0-exp.1",
			"artifacts":               map[string]any{"windows-x64": map[string]any{"sha256": desktopSHA256HexBytes(expZip), "size": len(expZip), "url_path": "/cli/" + cliVer + "/" + expName}},
			"issued_at":               "2026-12-20T12:00:00Z",
			"key_id":                  fx.trustKey.KeyID,
			"release_manifest_sha256": strings.Repeat("c", 64),
			"schema_version":          2,
			"version":                 cliVer,
		})
		if mErr != nil {
			t.Fatal(mErr)
		}
		otherRelDeskSig := fx.sign(t, release.DesktopExperimentalSigDomain, otherRelDesk)

		var rec reqRecorder
		srv, host := newServer(&rec, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("channel") == "experimental" {
				if strings.HasSuffix(r.URL.Path, ".sig") {
					_, _ = w.Write(otherRelDeskSig)
					return
				}
				_, _ = w.Write(otherRelDesk)
				return
			}
			if strings.HasSuffix(r.URL.Path, ".sig") {
				_, _ = w.Write(stableDeskSig)
				return
			}
			_, _ = w.Write(stableDesk)
		})
		opts := optsFor(srv, host, DesktopChannelExperimental)
		res, err := FetchAndVerifyDesktopUpdate(context.Background(), opts)
		if err != nil {
			t.Fatalf("expected fallback to ordinary after wrong-release experimental list, got %v", err)
		}
		if res.AppVersion != "0.2.0" {
			t.Fatalf("wrong-release experimental list must NEVER be accepted; got %q, want 0.2.0", res.AppVersion)
		}
		for _, u := range rec.urls {
			if strings.Contains(u, stableName+"?") {
				t.Fatalf("ordinary artifact request must not carry query string: %s", u)
			}
		}
	})

	// Extra: network/non-404 error on first experimental request returns directly with NO second round.
	t.Run("network_or_500_no_second_round", func(t *testing.T) {
		var rec reqRecorder
		srv, host := newServer(&rec, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("channel") == "experimental" {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			t.Errorf("must NOT issue second ordinary request after non-404 error: %s", r.URL.RequestURI())
			_, _ = w.Write(stableDesk)
		})
		opts := optsFor(srv, host, DesktopChannelExperimental)
		_, err := FetchAndVerifyDesktopUpdate(context.Background(), opts)
		if !errors.Is(err, ErrDesktopHTTPStatus) {
			t.Fatalf("expected ErrDesktopHTTPStatus on 500, got %v", err)
		}
	})
}
