package logincmd

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestLogoutAndKeyRevokeUnreadableServerAnswer(t *testing.T) {
	const (
		wantKeyMsg = "We couldn't confirm that the key was revoked. Check it on the website under " +
			"Account › Agent keys (https://session-exchange.com/account#account-agent-keys)."
		wantLogoutMsg = "You're signed out on this computer. We couldn't confirm it with the server: " +
			"check your sessions on the website under Account › Signed-in devices " +
			"(https://session-exchange.com/account#sessions)."
	)

	cases := []struct {
		name string
		mode string // "html200", "empty200", "drop"
	}{
		{name: "captive_portal_html_200", mode: "html200"},
		{name: "empty_200", mode: "empty200"},
		{name: "connection_drop", mode: "drop"},
	}

	for _, tc := range cases {
		t.Run("session/"+tc.name, func(t *testing.T) {
			isolate(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/auth/logout" {
					t.Errorf("unexpected path %q", r.URL.Path)
				}
				switch tc.mode {
				case "html200":
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("<html>Sign in to Wi-Fi</html>"))
				case "empty200":
					w.WriteHeader(http.StatusOK)
				case "drop":
					hj, ok := w.(http.Hijacker)
					if !ok {
						t.Error("hijack unsupported")
						return
					}
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
					}
				}
			}))
			defer srv.Close()

			base := strings.TrimPrefix(srv.URL, "http://")
			if err := saveLib(base); err != nil {
				t.Fatal(err)
			}
			const tok = "ge_sess_test_unreadable_session"
			if err := saveSession(cli.Streams{Out: io.Discard, Err: io.Discard}, tok); err != nil {
				t.Fatal(err)
			}

			var out, errb bytes.Buffer
			rc, err := Logout(cli.Streams{Out: &out, Err: &errb}, nil)
			if err != nil || rc != 0 {
				t.Fatalf("Logout rc=%d err=%v (out=%q err=%q)", rc, err, out.String(), errb.String())
			}
			if _, statErr := os.Stat(cli.SessionFile()); !os.IsNotExist(statErr) {
				t.Fatalf("local session file MUST be deleted, statErr=%v", statErr)
			}
			if !strings.Contains(errb.String(), wantLogoutMsg) {
				t.Fatalf("stderr = %q, want substring %q", errb.String(), wantLogoutMsg)
			}
			if strings.Contains(out.String()+errb.String(), tok) {
				t.Fatalf("token leaked in output")
			}
		})

		t.Run("library_key/"+tc.name, func(t *testing.T) {
			isolate(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/library/keys/self/revoke" {
					t.Errorf("unexpected path %q", r.URL.Path)
				}
				switch tc.mode {
				case "html200":
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("<html>Sign in to Wi-Fi</html>"))
				case "empty200":
					w.WriteHeader(http.StatusOK)
				case "drop":
					hj, ok := w.(http.Hijacker)
					if !ok {
						t.Error("hijack unsupported")
						return
					}
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
					}
				}
			}))
			defer srv.Close()

			base := strings.TrimPrefix(srv.URL, "http://")
			if err := saveLib(base); err != nil {
				t.Fatal(err)
			}
			const key = "ge_read_test_unreadable_library_key"
			if err := saveSession(cli.Streams{Out: io.Discard, Err: io.Discard}, key); err != nil {
				t.Fatal(err)
			}

			var out, errb bytes.Buffer
			rc, err := Logout(cli.Streams{Out: &out, Err: &errb}, nil)
			if err != nil || rc != 0 {
				t.Fatalf("Logout rc=%d err=%v (out=%q err=%q)", rc, err, out.String(), errb.String())
			}
			if _, statErr := os.Stat(cli.SessionFile()); !os.IsNotExist(statErr) {
				t.Fatalf("local key file MUST be deleted, statErr=%v", statErr)
			}
			if !strings.Contains(errb.String(), wantKeyMsg) {
				t.Fatalf("stderr = %q, want substring %q", errb.String(), wantKeyMsg)
			}
			if strings.Contains(out.String()+errb.String(), key) {
				t.Fatalf("key leaked in output")
			}
		})
	}

	t.Run("all_unreadable_deletes_and_warns_each", func(t *testing.T) {
		isolate(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK) // empty 200 -> unreadable
		}))
		defer srv.Close()

		base := strings.TrimPrefix(srv.URL, "http://")
		if err := saveLib(base); err != nil {
			t.Fatal(err)
		}
		_, old := cli.CfgDirs()
		if err := os.MkdirAll(old, 0o700); err != nil {
			t.Fatal(err)
		}
		oldSess := filepath.Join(old, "session")
		oldKey := filepath.Join(old, "apikey")
		if err := os.WriteFile(oldSess, []byte("ge_sess_old_unreadable"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(oldKey, []byte("ge_read_old_unreadable"), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errb bytes.Buffer
		rc, err := Logout(cli.Streams{Out: &out, Err: &errb}, []string{"--all"})
		if err != nil || rc != 0 {
			t.Fatalf("Logout --all rc=%d err=%v", rc, err)
		}
		for _, p := range []string{oldSess, oldKey} {
			if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
				t.Fatalf("%s MUST be deleted, statErr=%v", p, statErr)
			}
		}
		if !strings.Contains(out.String(), wantLogoutMsg) {
			t.Fatalf("stdout missing logout msg: %q", out.String())
		}
		if !strings.Contains(out.String(), wantKeyMsg) {
			t.Fatalf("stdout missing key revoke msg: %q", out.String())
		}
	})

	t.Run("http_503_keeps_existing_not_confirmed_text", func(t *testing.T) {
		isolate(t)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		base := strings.TrimPrefix(srv.URL, "http://")
		if err := saveLib(base); err != nil {
			t.Fatal(err)
		}
		if err := saveSession(cli.Streams{Out: io.Discard, Err: io.Discard}, "ge_sess_503"); err != nil {
			t.Fatal(err)
		}

		var out, errb bytes.Buffer
		rc, err := Logout(cli.Streams{Out: &out, Err: &errb}, nil)
		if err != nil || rc != 0 {
			t.Fatalf("Logout rc=%d err=%v", rc, err)
		}
		if _, statErr := os.Stat(cli.SessionFile()); !os.IsNotExist(statErr) {
			t.Fatalf("local session file MUST be deleted on 503, statErr=%v", statErr)
		}
		want := cli.Format(cli.LogoutTextNotConfirmed, "base", base, "domain", cli.PublicDomain)
		if !strings.Contains(errb.String(), want) {
			t.Fatalf("stderr = %q, want %q", errb.String(), want)
		}
	})
}
