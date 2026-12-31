package attachcmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	storeTestBase    = "reg.example"
	storeTestStaging = "staging.a4sx.example"
	storeTestMesh    = "msh_1"
	storeTestName    = "reviewer"
	storeTestOldKey  = "ge_read_oldkey000000000000000000000000000000"
	storeTestNewKey  = "ge_read_newkey111111111111111111111111111111"
)

type wireCall struct {
	Method string
	Host   string
	Path   string
	Token  string
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func errResp(status int, code string) *http.Response {
	return jsonResp(status, `{"error":{"code":"`+code+`","message":"x"}}`)
}

type storeFixture struct {
	dir     string
	keyPath string
	mu      sync.Mutex
	calls   []wireCall
	streams cli.Streams
}

func newStoreFixture(t *testing.T, handler func(*http.Request) (*http.Response, error)) *storeFixture {
	t.Helper()
	dir := t.TempDir()
	for _, k := range []string{"XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(k, dir)
	}
	t.Setenv("A4SX_BASE", storeTestBase)
	f := &storeFixture{
		dir:     dir,
		streams: cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}},
	}
	origTransport := cli.Transport
	cli.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		tok := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		f.mu.Lock()
		f.calls = append(f.calls, wireCall{
			Method: req.Method,
			Host:   req.Host,
			Path:   req.URL.Path,
			Token:  tok,
		})
		f.mu.Unlock()
		return handler(req)
	})
	t.Cleanup(func() { cli.Transport = origTransport })
	return f
}

func (f *storeFixture) seedStoredKey(t *testing.T, meshID, name, key, issuedBase string) string {
	t.Helper()
	p := cellKeyPath(meshID, name)
	if err := cli.EnsurePrivateDir(filepath.Dir(p), cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if issuedBase != "" {
		meta := cli.Obj{{K: "v", V: 1}, {K: "base", V: issuedBase}, {K: "name", V: name}}
		if err := cli.WritePrivate(strings.TrimSuffix(p, ".key")+".json", []byte(cli.DumpsPy(meta, 1)+"\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := cli.WritePrivate(p, []byte(key+"\n")); err != nil {
		t.Fatal(err)
	}
	f.keyPath = p
	return p
}

func (f *storeFixture) readKeyFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read key %s: %v", p, err)
	}
	return strings.TrimSpace(string(b))
}

func (f *storeFixture) revokedTokens() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if c.Method == "POST" && (c.Path == cellSelfRevoke || c.Path == "/library/keys/self/revoke") {
			out = append(out, c.Token)
		}
	}
	return out
}

func (f *storeFixture) getMeshCalls() []wireCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []wireCall
	for _, c := range f.calls {
		if c.Method == "GET" && strings.HasPrefix(c.Path, "/meshes/") {
			out = append(out, c)
		}
	}
	return out
}

func claimReplyObj(t *testing.T, meshID, name, token string) any {
	t.Helper()
	if meshID == "" {
		return reply(t, `{"token":"`+token+`","token_type":"library","scopes":["mesh:join"],"mesh_id":null,`+
			`"instance_id":"ins_9","cell_name":"`+name+`","cells":["ins_9"],"meshes":[],`+
			`"landing":{"standalone":true,"mesh_id":null},"token_id":"tid_new"}`)
	}
	return reply(t, `{"token":"`+token+`","token_type":"library","scopes":["mesh:join"],"mesh_id":"`+meshID+`",`+
		`"instance_id":"ins_9","cell_name":"`+name+`","cells":["ins_9"],"meshes":["`+meshID+`"],`+
		`"landing":{"standalone":false,"mesh_id":"`+meshID+`","mesh_name":"ring"},"token_id":"tid_new"}`)
}

// TestStoreApprovedTransientErrorsPreserveStoredKey proves that transient or ambiguous responses
// (network error, timeout, 500, 502, 503, 429, 409, 403 member_inactive, other 403/404) preserve
// the stored cell key untouched and revoke the newly claimed key (#2954).
func TestStoreApprovedTransientErrorsPreserveStoredKey(t *testing.T) {
	cases := []struct {
		name    string
		checkFn func() (*http.Response, error)
		wantWhy string
	}{
		{
			name:    "network_error",
			checkFn: func() (*http.Response, error) { return nil, errors.New("connection refused") },
			wantWhy: "no answer from " + storeTestBase,
		},
		{
			name:    "timeout",
			checkFn: func() (*http.Response, error) { return nil, context.DeadlineExceeded },
			wantWhy: "no answer from " + storeTestBase,
		},
		{
			name:    "http_500",
			checkFn: func() (*http.Response, error) { return errResp(500, "internal"), nil },
			wantWhy: storeTestBase + " answered HTTP 500",
		},
		{
			name:    "http_502",
			checkFn: func() (*http.Response, error) { return errResp(502, "bad_gateway"), nil },
			wantWhy: storeTestBase + " answered HTTP 502",
		},
		{
			name:    "http_503",
			checkFn: func() (*http.Response, error) { return errResp(503, "unavailable"), nil },
			wantWhy: storeTestBase + " answered HTTP 503",
		},
		{
			name:    "http_429",
			checkFn: func() (*http.Response, error) { return errResp(429, "rate_limited"), nil },
			wantWhy: storeTestBase + " answered HTTP 429",
		},
		{
			name:    "http_409",
			checkFn: func() (*http.Response, error) { return errResp(409, "merge_pending"), nil },
			wantWhy: storeTestBase + " answered HTTP 409",
		},
		{
			name:    "http_403_member_inactive",
			checkFn: func() (*http.Response, error) { return errResp(403, "member_inactive"), nil },
			wantWhy: storeTestBase + " answered HTTP 403",
		},
		{
			name:    "http_403_other",
			checkFn: func() (*http.Response, error) { return errResp(403, "forbidden"), nil },
			wantWhy: storeTestBase + " answered HTTP 403",
		},
		{
			name:    "http_404_other",
			checkFn: func() (*http.Response, error) { return errResp(404, "not_found"), nil },
			wantWhy: storeTestBase + " answered HTTP 404",
		},
	}

	for _, tc := range cases {
		for _, revokeConfirmed := range []bool{true, false} {
			suffix := "revoked"
			if !revokeConfirmed {
				suffix = "not_revoked"
			}
			t.Run(tc.name+"/"+suffix, func(t *testing.T) {
				f := newStoreFixture(t, func(req *http.Request) (*http.Response, error) {
					if req.Method == "GET" && req.URL.Path == "/meshes/"+storeTestMesh {
						return tc.checkFn()
					}
					if req.Method == "POST" && (req.URL.Path == cellSelfRevoke || req.URL.Path == "/library/keys/self/revoke") {
						if revokeConfirmed {
							return jsonResp(200, `{"status":"revoked"}`), nil
						}
						return errResp(500, "internal"), nil
					}
					return errResp(404, "not_found"), nil
				})
				p := f.seedStoredKey(t, storeTestMesh, storeTestName, storeTestOldKey, storeTestBase)

				cell, err := storeApproved(f.streams, storeTestBase, claimReplyObj(t, storeTestMesh, storeTestName, storeTestNewKey), nil)
				if err == nil || cell != nil {
					t.Fatalf("expected refusal, got cell=%+v err=%v", cell, err)
				}
				// Stored key MUST remain completely untouched!
				if got := f.readKeyFile(t, p); got != storeTestOldKey {
					t.Fatalf("stored key overwritten! got %q, want %q", got, storeTestOldKey)
				}
				// New key MUST have been revoked!
				revoked := f.revokedTokens()
				if len(revoked) == 0 || revoked[0] != storeTestNewKey {
					t.Fatalf("expected new key %q to be revoked, got %v", storeTestNewKey, revoked)
				}
				msg := err.Error()
				if !strings.Contains(msg, tc.wantWhy) {
					t.Errorf("error %q missing why %q", msg, tc.wantWhy)
				}
				if revokeConfirmed {
					if !strings.HasSuffix(msg, "then run the same command again") {
						t.Errorf("claim unchecked text must end with 'then run the same command again', got: %q", msg)
					}
					if strings.Contains(msg, "create the cell again") {
						t.Errorf("claim path must not say 'create the cell again', got: %q", msg)
					}
				} else {
					wantURL := "https://" + storeTestBase + meshConsoleCells
					if !strings.Contains(msg, wantURL) || !strings.Contains(msg, "couldn't confirm that the new cell's key was revoked") {
						t.Errorf("expected not-revoked text with %q, got: %q", wantURL, msg)
					}
				}
			})
		}
	}
}

// TestStoreApprovedDefinitiveGoneReplacesStoredKey proves that definitive registry "gone" answers
// (401, 404 mesh_not_found, 403 mesh_inactive, 403 cell_moved) allow replacing the stored cell key cleanly.
func TestStoreApprovedDefinitiveGoneReplacesStoredKey(t *testing.T) {
	cases := []struct {
		name string
		resp func() *http.Response
	}{
		{"401_auth_invalid", func() *http.Response { return errResp(401, "auth_invalid") }},
		{"404_mesh_not_found", func() *http.Response { return errResp(404, "mesh_not_found") }},
		{"403_mesh_inactive", func() *http.Response { return errResp(403, "mesh_inactive") }},
		{"403_cell_moved", func() *http.Response { return errResp(403, "cell_moved") }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newStoreFixture(t, func(req *http.Request) (*http.Response, error) {
				if req.Method == "GET" && req.URL.Path == "/meshes/"+storeTestMesh {
					return tc.resp(), nil
				}
				return errResp(500, "unexpected"), nil
			})
			p := f.seedStoredKey(t, storeTestMesh, storeTestName, storeTestOldKey, storeTestBase)

			cell, err := storeApproved(f.streams, storeTestBase, claimReplyObj(t, storeTestMesh, storeTestName, storeTestNewKey), nil)
			if err != nil || cell == nil {
				t.Fatalf("expected stored key replacement on %s, got cell=%+v err=%v", tc.name, cell, err)
			}
			if got := f.readKeyFile(t, p); got != storeTestNewKey {
				t.Fatalf("expected new key %q stored, got %q", storeTestNewKey, got)
			}
			if rev := f.revokedTokens(); len(rev) != 0 {
				t.Fatalf("new key must not be revoked when replacing gone key, got %v", rev)
			}
		})
	}
}

// TestStoreApprovedLiveAndStandaloneKeepKeyChecksRevoke verifies 200 live and standalone keeps
// preserve the stored key and check whether revokeNew succeeded (#2954).
func TestStoreApprovedLiveAndStandaloneKeepKeyChecksRevoke(t *testing.T) {
	for _, meshID := range []string{storeTestMesh, ""} {
		kind := "live_mesh"
		where := storeTestMesh
		if meshID == "" {
			kind = "standalone"
			where = "standalone"
		}
		for _, revokeConfirmed := range []bool{true, false} {
			suffix := "revoked"
			if !revokeConfirmed {
				suffix = "not_revoked"
			}
			t.Run(kind+"/"+suffix, func(t *testing.T) {
				f := newStoreFixture(t, func(req *http.Request) (*http.Response, error) {
					if req.Method == "GET" && req.URL.Path == "/meshes/"+storeTestMesh {
						return jsonResp(200, `{"mesh_id":"msh_1","name":"ring"}`), nil
					}
					if req.Method == "POST" && req.URL.Path == cellSelfRevoke {
						if revokeConfirmed {
							return jsonResp(200, `{"status":"revoked"}`), nil
						}
						return errResp(500, "internal"), nil
					}
					return errResp(500, "unexpected"), nil
				})
				p := f.seedStoredKey(t, meshID, storeTestName, storeTestOldKey, storeTestBase)

				cell, err := storeApproved(f.streams, storeTestBase, claimReplyObj(t, meshID, storeTestName, storeTestNewKey), nil)
				if err == nil || cell != nil {
					t.Fatalf("expected refusal, got cell=%+v err=%v", cell, err)
				}
				if got := f.readKeyFile(t, p); got != storeTestOldKey {
					t.Fatalf("stored key overwritten! got %q, want %q", got, storeTestOldKey)
				}
				if meshID == "" && len(f.getMeshCalls()) != 0 {
					t.Fatalf("standalone key must not query registry, got %v", f.getMeshCalls())
				}
				msg := err.Error()
				if !strings.Contains(msg, "("+where+")") {
					t.Errorf("expected (%s) in %q", where, msg)
				}
				if revokeConfirmed {
					if !strings.Contains(msg, "The new cell's key was revoked") {
						t.Errorf("expected confirmed revoke text, got %q", msg)
					}
				} else {
					wantURL := "https://" + storeTestBase + meshConsoleCells
					if !strings.Contains(msg, "couldn't confirm that the new cell's key was revoked") || !strings.Contains(msg, wantURL) {
						t.Errorf("expected kept-not-revoked text with %q, got %q", wantURL, msg)
					}
				}
			})
		}
	}
}

// TestStoreApprovedEmptySymlinkAndNonRegularReplacedWithoutQuery verifies that an empty key file,
// a symlink, or a non-regular file counts as gone and is never sent to the registry (#2954).
func TestStoreApprovedEmptySymlinkAndNonRegularReplacedWithoutQuery(t *testing.T) {
	t.Run("empty_file", func(t *testing.T) {
		f := newStoreFixture(t, func(req *http.Request) (*http.Response, error) {
			t.Fatalf("empty key file must not query registry, got %s %s", req.Method, req.URL.Path)
			return nil, nil
		})
		p := f.seedStoredKey(t, storeTestMesh, storeTestName, "   \n", storeTestBase)
		cell, err := storeApproved(f.streams, storeTestBase, claimReplyObj(t, storeTestMesh, storeTestName, storeTestNewKey), nil)
		if err != nil || cell == nil {
			t.Fatalf("expected empty key file to be replaced, got cell=%+v err=%v", cell, err)
		}
		if got := f.readKeyFile(t, p); got != storeTestNewKey {
			t.Fatalf("expected new key %q, got %q", storeTestNewKey, got)
		}
	})

	t.Run("symlink_never_followed", func(t *testing.T) {
		f := newStoreFixture(t, func(req *http.Request) (*http.Response, error) {
			t.Fatalf("symlink key file must not query registry, got %s %s", req.Method, req.URL.Path)
			return nil, nil
		})
		p := cellKeyPath(storeTestMesh, storeTestName)
		if err := cli.EnsurePrivateDir(filepath.Dir(p), cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(f.dir, "secret.txt")
		if err := os.WriteFile(target, []byte("do_not_read\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable without elevation on Windows: %v", err)
			}
			t.Fatal(err)
		}
		cell, err := storeApproved(f.streams, storeTestBase, claimReplyObj(t, storeTestMesh, storeTestName, storeTestNewKey), nil)
		if err != nil || cell == nil {
			t.Fatalf("expected symlink to be replaced, got cell=%+v err=%v", cell, err)
		}
		if got := f.readKeyFile(t, p); got != storeTestNewKey {
			t.Fatalf("expected new key %q, got %q", storeTestNewKey, got)
		}
		if got := f.readKeyFile(t, target); got != "do_not_read" {
			t.Fatalf("symlink target was modified! got %q", got)
		}
	})

	t.Run("non_regular_race_err_not_regular", func(t *testing.T) {
		f := newStoreFixture(t, func(req *http.Request) (*http.Response, error) {
			t.Fatalf("non-regular file must not query registry, got %s %s", req.Method, req.URL.Path)
			return nil, nil
		})
		p := f.seedStoredKey(t, storeTestMesh, storeTestName, storeTestOldKey, storeTestBase)
		origRead := readKey
		readKey = func(string) (string, error) { return "", cli.ErrNotRegular }
		t.Cleanup(func() { readKey = origRead })

		cell, err := storeApproved(f.streams, storeTestBase, claimReplyObj(t, storeTestMesh, storeTestName, storeTestNewKey), nil)
		if err != nil || cell == nil {
			t.Fatalf("expected ErrNotRegular to be treated as gone, got cell=%+v err=%v", cell, err)
		}
		if got := f.readKeyFile(t, p); got != storeTestNewKey {
			t.Fatalf("expected new key %q, got %q", storeTestNewKey, got)
		}
	})
}

// TestStoreApprovedReadAndLstatErrorsPreserveStoredKey proves that unreadable/corrupted/denied
// stored key files are treated as unknown (never wiped or overwritten).
func TestStoreApprovedReadAndLstatErrorsPreserveStoredKey(t *testing.T) {
	t.Run("lstat_permission_denied", func(t *testing.T) {
		f := newStoreFixture(t, func(req *http.Request) (*http.Response, error) {
			if req.Method == "POST" && req.URL.Path == cellSelfRevoke {
				return jsonResp(200, `{"status":"revoked"}`), nil
			}
			t.Fatalf("unexpected request %s %s", req.Method, req.URL.Path)
			return nil, nil
		})
		p := f.seedStoredKey(t, storeTestMesh, storeTestName, storeTestOldKey, storeTestBase)
		origLstat := lstatKey
		lstatKey = func(string) (os.FileInfo, error) { return nil, os.ErrPermission }
		t.Cleanup(func() { lstatKey = origLstat })

		_, err := storeApproved(f.streams, storeTestBase, claimReplyObj(t, storeTestMesh, storeTestName, storeTestNewKey), nil)
		if err == nil {
			t.Fatal("expected refusal on lstat EACCES")
		}
		if !strings.Contains(err.Error(), storeUnreadableWhy) {
			t.Errorf("expected %q in %q", storeUnreadableWhy, err.Error())
		}
		if got := f.readKeyFile(t, p); got != storeTestOldKey {
			t.Fatalf("stored key overwritten! got %q", got)
		}
		if rev := f.revokedTokens(); len(rev) != 1 || rev[0] != storeTestNewKey {
			t.Fatalf("expected new key revoked, got %v", rev)
		}
	})

	t.Run("read_permission_denied", func(t *testing.T) {
		f := newStoreFixture(t, func(req *http.Request) (*http.Response, error) {
			if req.Method == "POST" && req.URL.Path == cellSelfRevoke {
				return jsonResp(200, `{"status":"revoked"}`), nil
			}
			t.Fatalf("unexpected request %s %s", req.Method, req.URL.Path)
			return nil, nil
		})
		p := f.seedStoredKey(t, storeTestMesh, storeTestName, storeTestOldKey, storeTestBase)
		origRead := readKey
		readKey = func(string) (string, error) { return "", os.ErrPermission }
		t.Cleanup(func() { readKey = origRead })

		_, err := storeApproved(f.streams, storeTestBase, claimReplyObj(t, storeTestMesh, storeTestName, storeTestNewKey), nil)
		if err == nil || !strings.Contains(err.Error(), storeUnreadableWhy) {
			t.Fatalf("expected unreadable refusal, got %v", err)
		}
		if got := f.readKeyFile(t, p); got != storeTestOldKey {
			t.Fatalf("stored key overwritten! got %q", got)
		}
	})

	t.Run("invalid_utf8_key_file", func(t *testing.T) {
		f := newStoreFixture(t, func(req *http.Request) (*http.Response, error) {
			if req.Method == "POST" && req.URL.Path == cellSelfRevoke {
				return jsonResp(200, `{"status":"revoked"}`), nil
			}
			t.Fatalf("unexpected request %s %s", req.Method, req.URL.Path)
			return nil, nil
		})
		p := cellKeyPath(storeTestMesh, storeTestName)
		if err := cli.EnsurePrivateDir(filepath.Dir(p), cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		badBytes := []byte{0xff, 0xfe, 0xfd}
		if err := cli.WritePrivate(p, badBytes); err != nil {
			t.Fatal(err)
		}

		_, err := storeApproved(f.streams, storeTestBase, claimReplyObj(t, storeTestMesh, storeTestName, storeTestNewKey), nil)
		if err == nil || !strings.Contains(err.Error(), storeUnreadableWhy) {
			t.Fatalf("expected unreadable refusal on invalid UTF-8, got %v", err)
		}
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, badBytes) {
			t.Fatalf("undecodable key file was altered! got=%x err=%v", got, err)
		}
	})
}

// TestStoreApprovedAsksOnlyIssuingServer verifies the stored key is sent ONLY to the server that
// issued it (sidecar base), and when that server gives no answer the stored key is kept and the
// new key is revoked on the new claim's server.
func TestStoreApprovedAsksOnlyIssuingServer(t *testing.T) {
	f := newStoreFixture(t, func(req *http.Request) (*http.Response, error) {
		if req.Method == "GET" && req.Host == storeTestStaging && req.URL.Path == "/meshes/"+storeTestMesh {
			return nil, errors.New("connection refused")
		}
		if req.Method == "POST" && req.Host == storeTestBase && req.URL.Path == cellSelfRevoke {
			return jsonResp(200, `{"status":"revoked"}`), nil
		}
		t.Errorf("unexpected call: %s host=%s path=%s", req.Method, req.Host, req.URL.Path)
		return errResp(500, "unexpected"), nil
	})
	p := f.seedStoredKey(t, storeTestMesh, storeTestName, storeTestOldKey, storeTestStaging)

	_, err := storeApproved(f.streams, storeTestBase, claimReplyObj(t, storeTestMesh, storeTestName, storeTestNewKey), nil)
	if err == nil {
		t.Fatal("expected refusal when issuing server gives no answer")
	}
	if !strings.Contains(err.Error(), "no answer from "+storeTestStaging) {
		t.Errorf("expected issuing server host in error, got %q", err.Error())
	}
	if got := f.readKeyFile(t, p); got != storeTestOldKey {
		t.Fatalf("stored key overwritten! got %q", got)
	}
	gets := f.getMeshCalls()
	if len(gets) != 1 || gets[0].Host != storeTestStaging || gets[0].Token != storeTestOldKey {
		t.Fatalf("expected single GET to issuing server %s with old key, got %+v", storeTestStaging, gets)
	}
	if rev := f.revokedTokens(); len(rev) != 1 || rev[0] != storeTestNewKey {
		t.Fatalf("expected new key revoked on claim base, got %v", rev)
	}
}
