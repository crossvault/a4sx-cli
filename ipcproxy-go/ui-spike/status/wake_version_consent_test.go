package status

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestDecodeProxyStatusUntriedAndUnreadableVersions(t *testing.T) {
	raw := []byte(`{
		"cell": "c1",
		"grok_untried_version": "1.0.105",
		"codex_untried_version": "unknown",
		"codex_version_unreadable": true,
		"opencode_untried_version": "2.6.8",
		"opencode_untried_warning": "OpenCode 2.6.8 hasn't been tried with a4sx yet, so new messages wait and don't start this chat. In an untried version, a message from another cell might be able to do more than read and answer."
	}`)
	ps, err := DecodeProxyStatus(raw)
	if err != nil {
		t.Fatalf("DecodeProxyStatus: %v", err)
	}
	if ps.GrokUntriedVersion != "1.0.105" || ps.GrokVersionUnreadable {
		t.Fatalf("unexpected grok version fields: ver=%q unreadable=%v", ps.GrokUntriedVersion, ps.GrokVersionUnreadable)
	}
	if ps.CodexUntriedVersion != "unknown" || !ps.CodexVersionUnreadable {
		t.Fatalf("unexpected codex version fields: ver=%q unreadable=%v", ps.CodexUntriedVersion, ps.CodexVersionUnreadable)
	}
	if ps.OpenCodeUntriedVersion != "2.6.8" || ps.OpenCodeVersionUnreadable {
		t.Fatalf("unexpected opencode version fields: ver=%q unreadable=%v", ps.OpenCodeUntriedVersion, ps.OpenCodeVersionUnreadable)
	}

	// Legacy bool true without exact version must decode as unreadable ("unknown") — never blind consent!
	legacy := []byte(`{"cell":"c2","opencode_untried_version":true}`)
	psLegacy, err := DecodeProxyStatus(legacy)
	if err != nil {
		t.Fatalf("DecodeProxyStatus legacy: %v", err)
	}
	if psLegacy.OpenCodeUntriedVersion != "unknown" || !psLegacy.OpenCodeVersionUnreadable {
		t.Fatalf("legacy bool true must decode as unreadable unknown, got ver=%q unreadable=%v",
			psLegacy.OpenCodeUntriedVersion, psLegacy.OpenCodeVersionUnreadable)
	}
}

func TestAllowUntriedWakeVersionPersistsExactAndRetries(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("LOCALAPPDATA", home)
	t.Setenv("APPDATA", home)
	t.Setenv("XDG_STATE_HOME", home)
	t.Setenv("A4SX_HOME", home)

	const (
		meshID  = "msh_0123456789abcdef0123456789abcdef"
		iid     = "ins_55555555555555555555555555555555"
		cellTok = "cell_tok_retry_1234"
	)
	cellDir := filepath.Join(cli.CellsRoot(), meshID)
	if err := cli.EnsurePrivateDir(cellDir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(cellDir, "oc-cell.key"), []byte("dummy\n")); err != nil {
		t.Fatal(err)
	}
	meta := cli.Obj{
		{K: "scopes", V: []any{"mesh:join"}},
		{K: "name", V: "oc-cell"},
		{K: "instance_id", V: iid},
		{K: "cells", V: []any{iid}},
		{K: "meshes", V: []any{meshID}},
	}
	if err := cli.WritePrivate(filepath.Join(cellDir, "oc-cell.json"), []byte(cli.DumpsPy(meta, 1)+"\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.CellsList(cli.Streams{Out: io.Discard, Err: io.Discard}); err != nil {
		t.Fatal(err)
	}

	// Reject invalid/wildcard/unknown versions before writing anything.
	for _, bad := range []string{"", "unknown", "*", "any", "latest", "2.6.8;rm"} {
		res := AllowUntriedWakeVersionWithClient(cli.StateA4sx(), "oc-cell", iid, bad, nil)
		if res.OK || res.Error != "invalid_version" {
			t.Fatalf("bad version %q must be rejected with invalid_version, got %+v", bad, res)
		}
	}

	var gotPath, gotAuth, gotOrigin string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotOrigin = r.Header.Get("Origin")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "triggered": true})
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	attachDir := filepath.Join(cli.StateA4sx(), "attach", "cells")
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(map[string]any{
		"cell":        "oc-cell",
		"instance_id": iid,
		"pid":         os.Getpid(),
		"port":        port,
		"token":       cellTok,
	})
	if err := os.WriteFile(filepath.Join(attachDir, iid+".json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}

	res := AllowUntriedWakeVersionWithClient(cli.StateA4sx(), "oc-cell", iid, "v2.6.8", srv.Client())
	if !res.OK {
		t.Fatalf("AllowUntriedWakeVersionWithClient failed: %+v", res)
	}
	saved, err := cli.ReadCellWakeAllowedUntriedVersion(cli.CellsListPath(), iid)
	if err != nil || saved != "2.6.8" {
		t.Fatalf("saved wake_allowed_untried_version = %q, err=%v; want 2.6.8", saved, err)
	}
	if gotPath != "/v1/wake/retry-untried" || gotAuth != "Bearer "+cellTok || gotOrigin != "" {
		t.Fatalf("unexpected retry request: path=%q auth=%q origin=%q", gotPath, gotAuth, gotOrigin)
	}
}

func TestAppJSVerbatimUntriedVersionStrings(t *testing.T) {
	js, err := os.ReadFile(filepath.Join("..", "assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(js)
	for _, want := range []string{
		"${vi.label} ${verStr} hasn't been tried with a4sx yet, so new messages wait and don't start this chat. In an untried version, a message from another cell might be able to do more than read and answer.",
		"a4sx couldn't find out which version of ${vi.label} this is, so new messages wait and don't start this chat.",
		`const WAKE_UNTRIED_START_ANYWAY = "Start it anyway";`,
		`call("AllowUntriedWakeVersion", name, iid, verStr)`,
	} {
		if !strings.Contains(src, want) {
			t.Fatalf("app.js missing verbatim untried-version requirement: %q", want)
		}
	}
}
