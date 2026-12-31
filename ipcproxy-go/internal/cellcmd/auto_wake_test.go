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

func seedStandaloneCell(t *testing.T, name, iid string) {
	t.Helper()
	dir := filepath.Join(cli.CellsRoot(), "standalone")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, name+".key")
	if err := os.WriteFile(keyPath, []byte("ge_read_"+strings.Repeat("d", 52)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	meta := map[string]any{
		"v":           1,
		"scopes":      []string{"mesh:join"},
		"meshes":      []string{},
		"cells":       []string{iid},
		"name":        name,
		"instance_id": iid,
		"standalone":  true,
		"created":     "2026-12-25T00:00:00Z",
	}
	b, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, name+".json"), append(b, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCellWakeAndSlowDownReplies(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("APPDATA", filepath.Join(home, "config"))
	t.Setenv("A4SX_STATE_DIR", "")
	t.Setenv("A4SX_MESH_SESSION", "")

	meshID := "msh_" + strings.Repeat("1", 31) + "a"
	iidMesh := "ins_" + strings.Repeat("2", 32)
	iidSolo := "ins_" + strings.Repeat("3", 32)
	seedStoredCell(t, "alpha", meshID, iidMesh)
	seedStandaloneCell(t, "solo", iidSolo)

	// Set existing flags on alpha to confirm zero regression.
	if rc, _, _, err := runStream(MeshCellLocalLogin, "alpha", "on"); err != nil || rc != 0 {
		t.Fatalf("local-login on failed: rc=%d err=%v", rc, err)
	}
	if rc, _, _, err := runStream(MeshCellAutoAllow, "alpha", "on"); err != nil || rc != 0 {
		t.Fatalf("auto-allow on failed: rc=%d err=%v", rc, err)
	}
	if rc, _, _, err := runStream(MeshCellSelfGuard, "alpha", "off"); err != nil || rc != 0 {
		t.Fatalf("self-guard off failed: rc=%d err=%v", rc, err)
	}

	// --- cell wake: mesh cell ---
	if rc, out, _, err := runStream(CellWake, "alpha", "--mesh", meshID); err != nil || rc != 0 || !strings.Contains(out, "waking isn't set") {
		t.Fatalf("cell wake show unset failed: rc=%d err=%v out=%q", rc, err, out)
	}
	// Invalid state rejected.
	if _, _, _, err := runStream(CellWake, "alpha", "maybe"); err == nil {
		t.Fatalf("expected invalid state error for cell wake maybe")
	}
	// Transition unset -> on prints one-time consent notice.
	rc, out, _, err := runStream(CellWake, "alpha", "on", "--mesh", meshID)
	wantConsent := AutoWakeSetupConsent("AI")
	if err != nil || rc != 0 || !strings.Contains(out, wantConsent) || !strings.Contains(out, "by themselves") || strings.Contains(strings.ToLower(out), "auto-wake") {
		t.Fatalf("cell wake on failed: rc=%d err=%v out=%q", rc, err, out)
	}
	// Repeating on when already on does not repeat consent notice.
	rc, out, _, err = runStream(CellWake, "alpha", "on", "--mesh", meshID)
	if err != nil || rc != 0 || strings.Contains(out, wantConsent) {
		t.Fatalf("cell wake repeat on should not repeat consent: rc=%d err=%v out=%q", rc, err, out)
	}
	if rc, out, _, err := runStream(CellWake, "alpha", "--mesh", meshID); err != nil || rc != 0 || !strings.Contains(out, "waking is on.") {
		t.Fatalf("cell wake show on failed: rc=%d err=%v out=%q", rc, err, out)
	}
	// off
	if rc, out, _, err := runStream(CellWake, "alpha", "off", "--mesh", meshID); err != nil || rc != 0 || !strings.Contains(out, "wait until you ask for them.") || strings.Contains(strings.ToLower(out), "auto-wake") {
		t.Fatalf("cell wake off failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if pol, err := cli.ReadCellAutoWakePolicy(cli.CellsListPath(), iidMesh); err != nil || pol.State != "off" || !pol.SlowDownReplies {
		t.Fatalf("policy after off = (%+v, %v), want ({off true}, nil)", pol, err)
	}
	// unset
	if rc, out, _, err := runStream(CellWake, "alpha", "unset", "--mesh", meshID); err != nil || rc != 0 || !strings.Contains(out, "no setting of its own any more") || strings.Contains(strings.ToLower(out), "auto-wake") {
		t.Fatalf("cell wake unset failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if pol, err := cli.ReadCellAutoWakePolicy(cli.CellsListPath(), iidMesh); err != nil || pol.State != "unset" {
		t.Fatalf("policy after unset = (%+v, %v), want ({unset ...}, nil)", pol, err)
	}

	// --- cell wake: standalone cell ---
	if rc, out, _, err := runStream(CellWake, "solo", "on", "--mesh", "standalone"); err != nil || rc != 0 || !strings.Contains(out, wantConsent) {
		t.Fatalf("standalone cell wake on failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if rc, out, _, err := runStream(CellWake, "solo", "off", "--mesh", "standalone"); err != nil || rc != 0 || !strings.Contains(out, "wait until you ask for them.") {
		t.Fatalf("standalone cell wake off failed: rc=%d err=%v out=%q", rc, err, out)
	}

	// --- cell slow-down-replies: default ON, opt-out OFF, back ON/unset ---
	if rc, out, _, err := runStream(CellSlowDownReplies, "alpha", "--mesh", meshID); err != nil || rc != 0 || !strings.Contains(out, "on (default)") {
		t.Fatalf("slow-down show default failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if _, _, _, err := runStream(CellSlowDownReplies, "alpha", "bad"); err == nil {
		t.Fatalf("expected invalid state error for cell slow-down-replies bad")
	}
	if rc, out, _, err := runStream(CellSlowDownReplies, "alpha", "off", "--mesh", meshID); err != nil || rc != 0 || !strings.Contains(out, "now off") {
		t.Fatalf("slow-down off failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if pol, err := cli.ReadCellAutoWakePolicy(cli.CellsListPath(), iidMesh); err != nil || pol.SlowDownReplies {
		t.Fatalf("policy after slow-down off = (%+v, %v), want SlowDownReplies=false", pol, err)
	}
	if rc, out, _, err := runStream(CellSlowDownReplies, "alpha", "--mesh", meshID); err != nil || rc != 0 || !strings.Contains(out, "is off") {
		t.Fatalf("slow-down show off failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if rc, out, _, err := runStream(CellSlowDownReplies, "alpha", "on", "--mesh", meshID); err != nil || rc != 0 || !strings.Contains(out, "now on") {
		t.Fatalf("slow-down on failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if pol, err := cli.ReadCellAutoWakePolicy(cli.CellsListPath(), iidMesh); err != nil || !pol.SlowDownReplies {
		t.Fatalf("policy after slow-down on = (%+v, %v), want SlowDownReplies=true", pol, err)
	}
	if rc, out, _, err := runStream(CellSlowDownReplies, "solo", "off", "--mesh", "standalone"); err != nil || rc != 0 || !strings.Contains(out, "now off") {
		t.Fatalf("standalone slow-down off failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if rc, out, _, err := runStream(CellSlowDownReplies, "solo", "unset", "--mesh", "standalone"); err != nil || rc != 0 || !strings.Contains(out, "default (on)") {
		t.Fatalf("standalone slow-down unset failed: rc=%d err=%v out=%q", rc, err, out)
	}

	// Verify existing flags were untouched.
	lst := cli.CellsListRW(cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, false)
	found := false
	for _, c := range lst.Cells {
		if c.InstanceID == iidMesh {
			found = true
			if !c.LocalLogin || !c.AutoAllowIPC || !c.SelfGuardOff {
				t.Fatalf("existing flags regressed for alpha: %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("alpha not found in cells list")
	}

	// Corrupt cells.json: show must not rewrite it and prints fail-closed off message.
	if err := cli.WritePrivate(cli.CellsListPath(), []byte("{broken json")); err != nil {
		t.Fatal(err)
	}
	if rc, out, _, err := runStream(CellWake, "alpha", "--mesh", meshID); err != nil || rc != 0 || !strings.Contains(out, "waking is off, because the settings file couldn't be read.") {
		t.Fatalf("broken cells.json cell wake show failed: rc=%d err=%v out=%q", rc, err, out)
	}
	// Verify cells.json stayed untouched by read-only show.
	afterBytes, err := os.ReadFile(cli.CellsListPath())
	if err != nil || string(afterBytes) != "{broken json" {
		t.Fatalf("read-only cell wake show mutated broken cells.json: %q err=%v", string(afterBytes), err)
	}
	if rc, out, _, err := runStream(CellSlowDownReplies, "alpha", "--mesh", meshID); err != nil || rc != 0 || !strings.Contains(out, "on (default)") {
		t.Fatalf("broken cells.json slow-down show failed: rc=%d err=%v out=%q", rc, err, out)
	}
}

func TestCellWakeOpenCodePrintsVerbatimWarningWithConsent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("APPDATA", filepath.Join(home, "config"))
	t.Setenv("A4SX_STATE_DIR", "")
	t.Setenv("A4SX_MESH_SESSION", "")

	meshID := "msh_" + strings.Repeat("b", 32)
	iidOC := "ins_" + strings.Repeat("4", 32)
	iidCodex := "ins_" + strings.Repeat("5", 32)
	seedStoredCell(t, "oc-cell", meshID, iidOC)
	seedStoredCell(t, "cx-cell", meshID, iidCodex)

	bindingsPath := filepath.Join(cli.StateA4sx(), "attach", "bindings.json")
	if err := os.MkdirAll(filepath.Dir(bindingsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	bindingsBody := `{"v":1,"seq":1,"sessions":{` +
		`"s_oc":{"instance_id":"` + iidOC + `","cell":"oc-cell","harness":"opencode","seq":1},` +
		`"s_cx":{"instance_id":"` + iidCodex + `","cell":"cx-cell","harness":"codex","seq":1}}}`
	if err := cli.WritePrivate(bindingsPath, []byte(bindingsBody)); err != nil {
		t.Fatal(err)
	}

	const wantWarn = "OpenCode can read and write files, run commands and open web pages without asking you. A message from another cell can start that, even while nobody is here."
	if cli.OpenCodeAutoWakeWarningText != wantWarn {
		t.Fatalf("OpenCodeAutoWakeWarningText drift: got %q, want %q", cli.OpenCodeAutoWakeWarningText, wantWarn)
	}

	rc, out, _, err := runStream(CellWake, "oc-cell", "on", "--mesh", meshID)
	if err != nil || rc != 0 {
		t.Fatalf("CellWake oc-cell on failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if !strings.Contains(out, AutoWakeSetupConsent("OpenCode")) {
		t.Fatalf("CellWake oc-cell on missing existing wake consent sentence; out=%q", out)
	}
	if !strings.Contains(out, wantWarn) {
		t.Fatalf("CellWake oc-cell on missing exact OpenCode warning sentence; out=%q", out)
	}

	// Non-OpenCode cell must print consent without OpenCode warning.
	rc2, out2, _, err2 := runStream(CellWake, "cx-cell", "on", "--mesh", meshID)
	if err2 != nil || rc2 != 0 {
		t.Fatalf("CellWake cx-cell on failed: rc=%d err=%v out=%q", rc2, err2, out2)
	}
	if !strings.Contains(out2, AutoWakeSetupConsent("Codex")) {
		t.Fatalf("CellWake cx-cell on missing Codex consent; out=%q", out2)
	}
	if strings.Contains(out2, wantWarn) {
		t.Fatalf("CellWake cx-cell on must not print OpenCode warning; out=%q", out2)
	}
}

func TestCellWakeCursorPullOnlyStaysOff(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
	t.Setenv("APPDATA", filepath.Join(home, "config"))
	t.Setenv("A4SX_STATE_DIR", "")
	t.Setenv("A4SX_MESH_SESSION", "")

	meshID := "msh_" + strings.Repeat("c", 32)
	iidCur := "ins_" + strings.Repeat("6", 32)
	seedStoredCell(t, "cur-cell", meshID, iidCur)

	bindingsPath := filepath.Join(cli.StateA4sx(), "attach", "bindings.json")
	if err := os.MkdirAll(filepath.Dir(bindingsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	bindingsBody := `{"v":1,"seq":1,"sessions":{"s_cur":{"instance_id":"` + iidCur + `","cell":"cur-cell","harness":"cursor","seq":1}}}`
	if err := cli.WritePrivate(bindingsPath, []byte(bindingsBody)); err != nil {
		t.Fatal(err)
	}

	rc, out, _, err := runStream(CellWake, "cur-cell", "on", "--mesh", meshID)
	if err != nil || rc != 0 {
		t.Fatalf("CellWake cur-cell on failed: rc=%d err=%v out=%q", rc, err, out)
	}
	if !strings.Contains(out, "wait until you ask for them.") {
		t.Fatalf("CellWake cur-cell on must honestly report pull-only, got %q", out)
	}
	if strings.Contains(out, "start work in this chat by themselves") {
		t.Fatalf("CellWake cur-cell on must NOT claim Cursor wakes by itself, got %q", out)
	}
	pol, err := cli.ReadCellAutoWakePolicy(cli.CellsListPath(), iidCur)
	if err != nil || pol.State == "on" {
		t.Fatalf("Cursor cell policy after `cell wake on` = (%+v, %v), must NOT be on", pol, err)
	}
}
