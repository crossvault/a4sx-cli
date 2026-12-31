package attachcmd

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const testCellCode = "a4sx_mcc_abcdefghijklmnopqrstuv"

func redeemOK(edit func(map[string]any)) string {
	m := map[string]any{"token": storeTestNewKey, "token_type": "library", "scopes": []string{"mesh:join"}, "token_id": "tok_1",
		"mesh_id": storeTestMesh, "meshes": []string{storeTestMesh}, "cells": []string{"ins_9"}, "instance_id": "ins_9", "name": storeTestName}
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// pipeIn gives text to the reader of the code and returns what it left unread.
func pipeIn(t *testing.T, text string) (rest func() string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, text)
	_ = w.Close()
	old := codeStdin
	codeStdin = r
	t.Cleanup(func() { codeStdin = old; _ = r.Close() })
	return func() string { b, _ := io.ReadAll(r); return string(b) }
}

func exitWords(err error) string {
	var x *cli.ExitError
	if errors.As(err, &x) {
		return exitText(err)
	}
	return ""
}

func newCell(s cli.Streams, given, mesh string) (*cli.Cell, error) {
	store, err := CellByCode(s, given)
	if err != nil {
		return nil, err
	}
	return store(mesh, func(*cli.Cell) {})
}

// A code from the command line: amdx's note, the format checked at once, nothing read from stdin, nothing repeated.
func TestCellByTypedCode(t *testing.T) {
	for given, want := range map[string]string{testCellCode: "", " " + testCellCode + " ": "", testCellCode + "x": "isn't a cell code",
		"a4sx_minv_" + strings.Repeat("a", 30): "invite"} {
		f := newStoreFixture(t, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == cellRedeem {
				if b, _ := io.ReadAll(r.Body); !strings.Contains(string(b), `"`+testCellCode+`"`) {
					t.Errorf("sent %s", b)
				}
				return jsonResp(200, redeemOK(nil)), nil
			}
			return errResp(404, "x"), nil
		})
		rest := pipeIn(t, "for Claude\n")
		_, err := newCell(f.streams, given, "")
		said := f.streams.Err.(interface{ String() string }).String()
		if (err == nil) != (want == "") || !strings.Contains(exitWords(err), want) || !strings.Contains(said, "stays in your shell history") ||
			strings.Contains(said+exitWords(err), strings.TrimSpace(given)) || rest() != "for Claude\n" {
			t.Errorf("err %v, said %s", err, said)
		}
	}
}

func TestNewCellByCode(t *testing.T) {
	ok := func() (*http.Response, error) { return jsonResp(200, redeemOK(nil)), nil }
	for _, c := range []struct {
		name, in, mesh string
		redeem         func() (*http.Response, error)
		stored, live   bool // the key is kept; an older live cell has the name
		redeems        int
		revoked        bool
		want           string
	}{
		{name: "good", in: testCellCode + "\nrest\n", redeem: ok, stored: true, redeems: 1},
		{name: "pasted", in: "\n\ufeff\x1b[200~ " + testCellCode + "\x1b[201~\r\n", redeem: ok, stored: true, redeems: 1},
		{name: "this mesh", in: testCellCode, mesh: storeTestMesh, redeem: ok, stored: true, redeems: 1},
		{name: "another mesh", in: testCellCode, mesh: "msh_2", redeem: ok, redeems: 1, revoked: true, want: "msh_2"},
		{name: "live cell", in: testCellCode, redeem: ok, live: true, redeems: 1, revoked: true, want: "already holds the key"},
		{name: "nothing", in: "", redeem: ok, want: "nothing was sent"},
		{name: "blank lines", in: "\n\n\n\n\n" + testCellCode, redeem: ok, want: "nothing was sent"},
		{name: "not a code", in: "hello\n", redeem: ok, want: "isn't a cell code"},
		{name: "too long", in: testCellCode + "x\n", redeem: ok, want: "isn't a cell code"},
		{name: "invite", in: "a4sx_minv_" + strings.Repeat("a", 30) + "\n", redeem: ok, want: "invite"},
		{name: "used", in: testCellCode, redeem: func() (*http.Response, error) { return errResp(404, "cell_code_not_found"), nil }, redeems: 1, want: "already used"},
		{name: "expired", in: testCellCode, redeem: func() (*http.Response, error) { return errResp(410, "cell_code_expired"), nil }, redeems: 1, want: "has expired"},
		{name: "old server", in: testCellCode, redeem: func() (*http.Response, error) { return errResp(404, "not_found"), nil }, redeems: 1, want: "doesn't offer cells"},
		{name: "too many tries", in: testCellCode, redeem: func() (*http.Response, error) { return errResp(429, "rate_limited"), nil }, redeems: 1, want: "too many attempts"},
		{name: "no answer", in: testCellCode, redeem: func() (*http.Response, error) { return nil, errors.New("reset") }, redeems: 1, want: "may be used"},
		{name: "server repeats the code", in: testCellCode, redeem: func() (*http.Response, error) {
			return jsonResp(400, `{"error":{"code":"bad","message":"no such `+testCellCode+`"}}`), nil
		}, redeems: 1, want: "nothing was stored"},
		{name: "a wider key", in: testCellCode, redeem: func() (*http.Response, error) {
			return jsonResp(200, redeemOK(func(m map[string]any) { m["scopes"] = []string{"mesh:join", "library:read"} })), nil
		}, redeems: 1, revoked: true, want: "not a key for one cell"},
	} {
		t.Run(c.name, func(t *testing.T) {
			redeems := 0
			f := newStoreFixture(t, func(r *http.Request) (*http.Response, error) {
				switch {
				case r.URL.Path == cellRedeem:
					redeems++
					b, _ := io.ReadAll(r.Body)
					if !strings.Contains(string(b), testCellCode) || r.Header.Get("Authorization") != "" {
						t.Errorf("the request: %s, signed in %v", b, r.Header.Get("Authorization") != "")
					}
					return c.redeem()
				case strings.HasSuffix(r.URL.Path, "/revoke"):
					return jsonResp(200, `{"ok":true,"revoked":true}`), nil
				}
				return jsonResp(200, `{"name":"lab","mesh_id":"`+storeTestMesh+`"}`), nil
			})
			path := cellKeyPath(storeTestMesh, storeTestName)
			if c.live {
				f.seedStoredKey(t, storeTestMesh, storeTestName, storeTestOldKey, storeTestBase)
			}
			rest := pipeIn(t, c.in)
			cell, err := newCell(f.streams, "-", c.mesh)
			said := exitWords(err) + f.streams.Err.(interface{ String() string }).String() + f.streams.Out.(interface{ String() string }).String()
			if redeems != c.redeems || (err == nil) != c.stored || !strings.Contains(said, c.want) {
				t.Fatalf("redeemed %d times, err %v: %s", redeems, err, said)
			}
			if strings.Contains(said, testCellCode) || strings.Contains(said, storeTestNewKey) {
				t.Errorf("a secret was shown: %s", said)
			}
			if got := slices.Contains(f.revokedTokens(), storeTestNewKey); got != c.revoked {
				t.Errorf("the new key given back: %v", got)
			}
			raw, rerr := os.ReadFile(path)
			switch {
			case c.stored:
				if rerr != nil || strings.TrimSpace(string(raw)) != storeTestNewKey || cell.Name != storeTestName || cell.MeshID != storeTestMesh {
					t.Errorf("stored %v, cell %+v", rerr, cell)
				}
				if lst, lerr := cli.CellsList(f.streams); lerr != nil || len(lst.Cells) != 1 || lst.Cells[0].InstanceID != "ins_9" {
					t.Errorf("the list: %v %+v", lerr, lst)
				}
				if c.name == "good" && rest() != "rest\n" {
					t.Error("more than the code's line was read")
				}
			case c.live:
				if strings.TrimSpace(string(raw)) != storeTestOldKey {
					t.Error("the older cell's key was changed")
				}
			case rerr == nil:
				t.Error("a key was stored")
			}
			_ = filepath.WalkDir(f.dir, func(p string, d os.DirEntry, _ error) error {
				if d != nil && d.Type().IsRegular() {
					if b, _ := os.ReadFile(p); strings.Contains(string(b), testCellCode) {
						t.Errorf("the code is in %s", p)
					}
				}
				return nil
			})
		})
	}
}

// Where a key can't be stored, the code isn't read, so it can still be used.
func TestNewCellByCodeReadsNothingWithoutAPlaceForTheKey(t *testing.T) {
	f := newStoreFixture(t, func(r *http.Request) (*http.Response, error) {
		t.Errorf("a request: %s", r.URL.Path)
		return errResp(500, "x"), nil
	})
	if err := os.MkdirAll(filepath.Dir(cli.CellsRoot()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli.CellsRoot(), []byte("in the way"), 0o600); err != nil {
		t.Fatal(err)
	}
	rest := pipeIn(t, testCellCode+"\n")
	if _, err := newCell(f.streams, "-", ""); err == nil || !strings.Contains(exitWords(err), "The code wasn't read") {
		t.Errorf("err %v", err)
	}
	if rest() != testCellCode+"\n" {
		t.Error("the code was read")
	}
}

// The question about cells that already run here comes before the code is read; a no leaves the code unused.
func TestNewCellByCodeAsksAboutRunningCellsFirst(t *testing.T) {
	f := newStoreFixture(t, func(r *http.Request) (*http.Response, error) {
		t.Errorf("a request: %s", r.URL.Path)
		return errResp(500, "x"), nil
	})
	old := keyStoreAsk
	keyStoreAsk = func(cli.Streams) error { return cli.Exit("declined") }
	t.Cleanup(func() { keyStoreAsk = old })
	rest := pipeIn(t, testCellCode+"\n")
	if _, err := newCell(f.streams, "-", ""); err == nil || exitWords(err) != "declined" || rest() != testCellCode+"\n" {
		t.Errorf("err %v, or the code was read", err)
	}
}

// A new key that can't take its place goes back, and the older key of that name stays as it is.
func TestNewKeyThatIsNotStored(t *testing.T) {
	for _, c := range []struct {
		name, older, base string // an older key and the server noted for it
		cell              string // the new cell's name
		blocked           bool   // the key can't be written
		status            int    // the answer about the older key
		revoked           bool
		want              string
	}{
		{name: "older key unclear", older: storeTestOldKey, base: storeTestBase, status: 503, revoked: true, want: "couldn't check whether it is still in use"},
		{name: "older key without its server", older: storeTestOldKey, status: 401, revoked: true, want: "no note of which server"},
		{name: "can't be written", blocked: true, revoked: true, want: "could not store the cell key"},
		{name: "name too long", cell: strings.Repeat("n", 49), want: "more than 48 characters"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newStoreFixture(t, func(r *http.Request) (*http.Response, error) {
				switch {
				case r.URL.Path == cellRedeem:
					return jsonResp(200, redeemOK(func(m map[string]any) {
						if c.cell != "" {
							m["name"] = c.cell
						}
					})), nil
				case strings.HasSuffix(r.URL.Path, "/revoke"):
					return jsonResp(200, `{"ok":true}`), nil
				case r.Header.Get("Authorization") == "Bearer "+storeTestOldKey:
					return errResp(c.status, "x"), nil
				}
				return jsonResp(200, `{"name":"lab"}`), nil
			})
			path := cellKeyPath(storeTestMesh, storeTestName)
			if c.older != "" {
				f.seedStoredKey(t, storeTestMesh, storeTestName, c.older, c.base)
			}
			if c.blocked { // a folder where the file beside the key goes
				if err := os.MkdirAll(filepath.Join(strings.TrimSuffix(path, ".key")+".json", "x"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			pipeIn(t, testCellCode+"\n")
			_, err := newCell(f.streams, "-", "")
			if err == nil || !strings.Contains(exitWords(err), c.want) {
				t.Errorf("err %v", err)
			}
			if got := slices.Contains(f.revokedTokens(), storeTestNewKey); got != c.revoked {
				t.Errorf("the new key given back: %v", got)
			}
			if c.older != "" && f.readKeyFile(t, path) != c.older {
				t.Error("the older key was changed")
			}
			if c.base == "" && slices.ContainsFunc(f.calls, func(w wireCall) bool { return w.Token == storeTestOldKey }) {
				t.Error("the older key was sent to a server that may not be its own")
			}
			if c.older == "" {
				if _, err := os.Lstat(path); err == nil {
					t.Error("a key was stored")
				}
			}
			if lst, err := cli.CellsList(f.streams); err != nil || len(lst.Cells) != 0 {
				t.Errorf("the list: %v %+v", err, lst)
			}
		})
	}
}

// An answer that is more than a plain key for one cell of one mesh isn't taken.
func TestRedeemReplyIsOneCellsKeyOnly(t *testing.T) {
	reply := func(edit func(map[string]any)) any {
		v, err := cli.LoadsOrdered([]byte(redeemOK(edit)))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if redeemReply(reply(nil)) == nil {
		t.Fatal("a good answer is refused")
	}
	for name, edit := range map[string]func(map[string]any){
		"bound to something":     func(m map[string]any) { m["binding"] = map[string]any{"k": "v"} },
		"another kind of key":    func(m map[string]any) { m["token_type"] = "session" },
		"no kind of key":         func(m map[string]any) { delete(m, "token_type") },
		"two cells":              func(m map[string]any) { m["cells"] = []string{"ins_9", "ins_8"} },
		"another cell":           func(m map[string]any) { m["cells"] = []string{"ins_8"} },
		"two meshes":             func(m map[string]any) { m["meshes"] = []string{storeTestMesh, "msh_2"} },
		"nested: bound":          func(m map[string]any) { m["scope"] = map[string]any{"binding": "b"} },
		"nested: more cells":     func(m map[string]any) { m["scope"] = map[string]any{"cells": []string{"ins_9", "ins_8"}} },
		"nested: another mesh":   func(m map[string]any) { m["scope"] = map[string]any{"meshes": []string{"msh_2"}} },
		"nested: not a record":   func(m map[string]any) { m["scope"] = "mesh:join" },
		"a name that is no name": func(m map[string]any) { m["name"] = "../x" },
	} {
		if redeemReply(reply(edit)) != nil {
			t.Errorf("taken: %s", name)
		}
	}
}
