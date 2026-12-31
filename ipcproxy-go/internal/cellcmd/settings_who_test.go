package cellcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func seedStoredCell(t *testing.T, name, meshID, iid string) {
	t.Helper()
	dir := filepath.Join(cli.CellsRoot(), meshID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, name+".key")
	if err := os.WriteFile(keyPath, []byte("ge_read_"+strings.Repeat("c", 52)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{
		"v":           1,
		"scopes":      []string{"mesh:join"},
		"meshes":      []string{meshID},
		"cells":       []string{iid},
		"name":        name,
		"instance_id": iid,
		"mesh_name":   "review-ring",
		"created":     "2026-12-18T00:00:00Z",
	}
	b, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, name+".json"), append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runStream(fn func(cli.Streams, []string) (int, error), argv ...string) (int, string, string, error) {
	var out, errb bytes.Buffer
	rc, err := fn(cli.Streams{Out: &out, Err: &errb}, argv)
	return rc, out.String(), errb.String(), err
}

func TestLocalMeshCellSettings(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("A4SX_STATE_DIR", "")
	t.Setenv("A4SX_MESH_SESSION", "")

	meshID := "msh_" + strings.Repeat("0", 31) + "1"
	iid := "ins_" + strings.Repeat("7", 32)
	seedStoredCell(t, "alpha", meshID, iid)

	// default
	if rc, out, _, err := runStream(MeshCellDefault, "alpha"); err != nil || rc != 0 || !strings.Contains(out, "default cell") {
		t.Fatalf("default failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if lst := cli.CellsListRW(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, false); lst.Default != iid {
		t.Fatalf("expected default=%s, got %q", iid, lst.Default)
	}

	// pin / unpin
	if rc, out, _, err := runStream(MeshCellPin, "alpha", "beta"); err != nil || rc != 0 || !strings.Contains(out, "beta") {
		t.Fatalf("pin failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if _, _, _, err := runStream(MeshCellPin, "alpha", "alpha"); err == nil {
		t.Fatalf("pin self should fail")
	}
	if rc, out, _, err := runStream(MeshCellUnpin, "alpha", "beta"); err != nil || rc != 0 || !strings.Contains(out, "no longer pins") {
		t.Fatalf("unpin failed: rc=%d err=%v out=%q", rc, err, out)
	}

	// local-login
	if rc, out, _, err := runStream(MeshCellLocalLogin, "alpha", "on"); err != nil || rc != 0 || !strings.Contains(out, "Claude Code sign-in") {
		t.Fatalf("local-login on failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if _, _, _, err := runStream(MeshCellLocalLogin, "alpha", "bad"); err == nil {
		t.Fatalf("local-login invalid state should fail")
	}

	// auto-allow
	if rc, out, _, err := runStream(MeshCellAutoAllow, "alpha"); err != nil || rc != 0 || !strings.Contains(out, "not set") {
		t.Fatalf("auto-allow show failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if rc, _, _, err := runStream(MeshCellAutoAllow, "alpha", "on"); err != nil || rc != 0 {
		t.Fatalf("auto-allow on failed: rc=%d err=%v", rc, err)
	}
	if rc, out, _, err := runStream(MeshCellAutoAllow, "alpha"); err != nil || rc != 0 || !strings.Contains(out, "auto-allow is on") {
		t.Fatalf("auto-allow show on failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if rc, _, _, err := runStream(MeshCellAutoAllow, "alpha", "unset"); err != nil || rc != 0 {
		t.Fatalf("auto-allow unset failed: rc=%d err=%v", rc, err)
	}

	// self-guard
	if rc, out, _, err := runStream(MeshCellSelfGuard, "alpha"); err != nil || rc != 0 || !strings.Contains(out, "follows config") {
		t.Fatalf("self-guard show failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if rc, out, _, err := runStream(MeshCellSelfGuard, "alpha", "on"); err != nil || rc != 0 || !strings.Contains(out, "set to on") {
		t.Fatalf("self-guard on failed: rc=%d err=%v out=%q", rc, err, out)
	}

	// follow
	if rc, out, _, err := runStream(MeshCellFollow, "alpha", "on"); err != nil || rc != 0 || !strings.Contains(out, "follows it") {
		t.Fatalf("follow on failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if rc, out, _, err := runStream(MeshCellFollow, "alpha", "off"); err != nil || rc != 0 || !strings.Contains(out, "no longer follows") {
		t.Fatalf("follow off failed: rc=%d err=%v out=%q", rc, err, out)
	}
}

func TestCellWhoFromSnapshot(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	state := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("A4SX_STATE_DIR", "")
	ov := filepath.Join(state, "a4sx", "harness", "alpha", "claude")
	if err := os.MkdirAll(ov, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", ov)
	t.Setenv("A4SX_MESH_SESSION", "1")

	meshID := "msh_" + strings.Repeat("0", 31) + "1"
	peerIID := "ins_" + strings.Repeat("a", 32)
	peerAID := "I" + strings.Repeat("A", 43)
	snap := map[string]any{
		"v":     1,
		"at":    "2026-12-18T00:00:00Z",
		"agent": "alpha",
		"launch": map[string]any{
			"mesh_id":   meshID,
			"mesh_name": "review-ring",
		},
		"meshes": []any{
			map[string]any{
				"mesh_id": meshID,
				"peers": []any{
					map[string]any{
						"instance_id": peerIID,
						"name":        "beta",
						"aid":         peerAID,
						"may_in":      true,
						"may_out":     true,
						"link":        "relay",
						"lan":         false,
					},
				},
			},
		},
	}
	b, _ := json.MarshalIndent(snap, "", "  ")
	if err := os.WriteFile(filepath.Join(ov, diagFile), b, 0o600); err != nil {
		t.Fatal(err)
	}

	// Bad id -> exit 2 + JSON error
	if rc, out, errb, err := runStream(Who, "not-an-id", "--json"); err != nil || rc != 2 || !strings.Contains(out, `"bad_id"`) || errb == "" {
		t.Fatalf("who bad_id: rc=%d err=%v out=%q errb=%q", rc, err, out, errb)
	}
	// Found by full instance id -> exit 0 + JSON
	if rc, out, _, err := runStream(Who, peerIID, "--json"); err != nil || rc != 0 || !strings.Contains(out, `"found": true`) {
		t.Fatalf("who found iid: rc=%d err=%v out=%q", rc, err, out)
	}
	// Found by short id (human)
	if rc, out, _, err := runStream(Who, "aaaaaaaa"); err != nil || rc != 0 || !strings.Contains(out, "beta") || !strings.Contains(out, "relay") {
		t.Fatalf("who found short: rc=%d err=%v out=%q", rc, err, out)
	}
	// Unknown -> exit 1
	if rc, out, _, err := runStream(Who, "ins_"+strings.Repeat("f", 32), "--json"); err != nil || rc != 1 || !strings.Contains(out, `"found": false`) {
		t.Fatalf("who unknown: rc=%d err=%v out=%q", rc, err, out)
	}
}
