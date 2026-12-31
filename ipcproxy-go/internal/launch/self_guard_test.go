package launch

import (
	"bytes"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func extractDenyLists(t *testing.T, obj pyjson.Obj) (editDeny []string, denyWrite []string, denyRead []string) {
	t.Helper()
	perms, ok := cli.Get(obj, "permissions")
	if !ok {
		t.Fatal("missing permissions")
	}
	if po, ok := perms.(pyjson.Obj); ok {
		if dv, ok := cli.Get(po, "deny"); ok {
			if ss, ok := dv.([]string); ok {
				editDeny = ss
			}
		}
	}
	if sb, ok := cli.Get(obj, "sandbox"); ok {
		if so, ok := sb.(pyjson.Obj); ok {
			if fs, ok := cli.Get(so, "filesystem"); ok {
				if fo, ok := fs.(pyjson.Obj); ok {
					if dw, ok := cli.Get(fo, "denyWrite"); ok {
						if ss, ok := dw.([]string); ok {
							denyWrite = ss
						}
					}
					if dr, ok := cli.Get(fo, "denyRead"); ok {
						if ss, ok := dr.([]string); ok {
							denyRead = ss
						}
					}
				}
			}
		}
	}
	return editDeny, denyWrite, denyRead
}

func pathCoveredByEdit(rules []string, target string) bool {
	for _, form := range PathForms(target) {
		if slices.Contains(rules, "Edit(/"+form+")") {
			return true
		}
		// Also check any ancestor directory rule Edit(/ancestor/**)
		cur := path.Dir(form) // the rules have forward slashes on every system
		for cur != "" && cur != "/" && cur != "." {
			if slices.Contains(rules, "Edit(/"+cur+"/**)") {
				return true
			}
			next := path.Dir(cur)
			if next == cur {
				break
			}
			cur = next
		}
	}
	return false
}

func pathCoveredByList(entries []string, target string) bool {
	for _, form := range PathForms(target) {
		if slices.Contains(entries, form) {
			return true
		}
		cur := path.Dir(form) // the rules have forward slashes on every system
		for cur != "" && cur != "/" && cur != "." {
			if slices.Contains(entries, cur) {
				return true
			}
			next := path.Dir(cur)
			if next == cur {
				break
			}
			cur = next
		}
	}
	return false
}

func TestSelfGuardOffFreesProjectClaudeAndCfgFilesButKeepsSensitiveDenied(t *testing.T) {
	home := t.TempDir()
	state := filepath.Join(home, "state")
	cfgDir := filepath.Join(home, "cfg")
	work := filepath.Join(home, "work")
	for _, d := range []string{state, cfgDir, work, filepath.Join(state, "a4sx", "harness", "othercell", "claude")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	// Seed config.json, profiles.json, cells.json, session, apikey in CFG_DIR
	realCfgDir := cli.CfgDir()
	if err := os.MkdirAll(realCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"config.json", "profiles.json", "cells.json", "session", "apikey"} {
		if err := os.WriteFile(filepath.Join(realCfgDir, fn), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ov := filepath.Join(state, "a4sx", "harness", "cell01", "claude")
	if err := os.MkdirAll(ov, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. self_guard=off and no cell has self_guard=on -> project .claude, config.json, profiles.json FREE
	objOff, err := RenderSettings(SettingsOptions{
		Overlay: ov, Name: "cell01", Island: "isl-123456", Cwd: work,
		Sandbox: true, Mesh: true, SelfGuardOff: true, CfgFilesFree: true,
		SkipGoInstallDenies: true,
	})
	if err != nil {
		t.Fatalf("RenderSettings(off): %v", err)
	}
	editOff, dwOff, drOff := extractDenyLists(t, objOff)

	freePaths := []string{
		filepath.Join(work, ".claude", "settings.json"),
		filepath.Join(work, ".claude", "settings.local.json"),
		filepath.Join(work, ".claude", "hooks", "myhook.sh"),
		filepath.Join(realCfgDir, "config.json"),
		filepath.Join(realCfgDir, "profiles.json"),
	}
	for _, p := range freePaths {
		if pathCoveredByEdit(editOff, p) {
			t.Errorf("self_guard=off: %q should NOT be in Edit deny", p)
		}
		if pathCoveredByList(dwOff, p) {
			t.Errorf("self_guard=off: %q should NOT be in sandbox denyWrite", p)
		}
	}

	stillDeniedWrite := []string{
		filepath.Join(realCfgDir, "cells.json"),
		filepath.Join(realCfgDir, "session"),
		filepath.Join(realCfgDir, "apikey"),
		filepath.Join(state, "a4sx", "keys", "mesh-join.key"),
		filepath.Join(state, "a4sx", CellConsentFile),
		filepath.Join(state, "a4sx", AgentHostDir, AgentHostTokenFile),
		filepath.Join(state, "a4sx", "harness", "othercell", "claude", "settings.json"),
		filepath.Join(UserClaudeDir(), "settings.json"),
		filepath.Join(UserClaudeDir(), "hooks", "h.sh"),
	}
	for _, p := range stillDeniedWrite {
		if !pathCoveredByEdit(editOff, p) {
			t.Errorf("self_guard=off: %q MUST stay in Edit deny", p)
		}
		if !pathCoveredByList(dwOff, p) {
			t.Errorf("self_guard=off: %q MUST stay in sandbox denyWrite", p)
		}
	}
	if !pathCoveredByList(drOff, filepath.Join(state, "a4sx", "keys", "mesh-join.key")) {
		t.Errorf("self_guard=off: mesh-join.key MUST stay in sandbox denyRead")
	}

	// 2. Another cell has self_guard=on -> config.json and profiles.json DENIED for every cell started after that
	cells := cli.CellList{Cells: []cli.Cell{
		{StoredCell: cli.StoredCell{Name: "cell01", InstanceID: "ins_0000000000000001"}},
		{StoredCell: cli.StoredCell{Name: "othercell", InstanceID: "ins_0000000000000002"}, SelfGuard: true},
	}}
	dec := ResolveSelfGuard(cells.Cells[0], nil, false, cells)
	if dec.On || !dec.AnyCellOn || dec.CfgFilesFree() {
		t.Fatalf("ResolveSelfGuard with sibling on = %+v, want On=false AnyCellOn=true CfgFilesFree=false", dec)
	}
	objSib, err := RenderSettings(SettingsOptions{
		Overlay: ov, Name: "cell01", Island: "isl-123456", Cwd: work,
		Sandbox: true, Mesh: true, SelfGuardOff: !dec.On, CfgFilesFree: dec.CfgFilesFree(),
		SkipGoInstallDenies: true,
	})
	if err != nil {
		t.Fatalf("RenderSettings(sibling on): %v", err)
	}
	editSib, dwSib, _ := extractDenyLists(t, objSib)
	for _, p := range []string{filepath.Join(realCfgDir, "config.json"), filepath.Join(realCfgDir, "profiles.json")} {
		if !pathCoveredByEdit(editSib, p) || !pathCoveredByList(dwSib, p) {
			t.Errorf("sibling self_guard=on: %q MUST be denied in Edit & denyWrite", p)
		}
	}

	// 3. Symlink <cwd>/.claude -> ~/.claude (and cwd == $HOME) keeps protected target blocked
	linkWork := filepath.Join(home, "linkwork")
	if err := os.MkdirAll(linkWork, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(UserClaudeDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	cwds := []string{linkWork, filepath.Dir(UserClaudeDir())}
	if err := os.Symlink(UserClaudeDir(), filepath.Join(linkWork, ".claude")); err != nil {
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
		cwds = cwds[1:] // an ordinary Windows account may not make symbolic links
	}
	// Whether evaluated for linkWork or $HOME, ~/.claude/settings.json stays covered by Edit + denyWrite.
	for _, testCwd := range cwds {
		objL, err := RenderSettings(SettingsOptions{
			Overlay: ov, Name: "cell01", Island: "isl-123456", Cwd: testCwd,
			Sandbox: true, Mesh: true, SelfGuardOff: true, CfgFilesFree: true,
			SkipGoInstallDenies: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		eL, dwL, _ := extractDenyLists(t, objL)
		target := filepath.Join(testCwd, ".claude", "settings.json")
		if !pathCoveredByEdit(eL, target) || !pathCoveredByList(dwL, target) {
			t.Errorf("cwd=%q: symlink/HOME target %q MUST stay denied in Edit & denyWrite", testCwd, target)
		}
	}

	// 4. Unreadable config.json counts as self_guard=on, emits notice, and still goes on
	decBad := ResolveSelfGuard(cells.Cells[0], nil, true, cli.CellList{})
	if !decBad.On || !decBad.CfgUnreadable || decBad.CfgFilesFree() {
		t.Fatalf("ResolveSelfGuard(unreadable) = %+v, want On=true CfgUnreadable=true", decBad)
	}
	var buf bytes.Buffer
	SaySelfGuard(&buf, cells.Cells[0], work, decBad)
	if !strings.Contains(buf.String(), "config.json could not be read; starting with self_guard on") {
		t.Fatalf("unreadable notice = %q", buf.String())
	}

	// 5. Notice is shown once per computer in the review's approved wording on a TTY, then silent on subsequent starts
	origIsTTY := isTTY
	isTTY = func(io.Writer) bool { return true }
	t.Cleanup(func() { isTTY = origIsTTY })
	decOff := ResolveSelfGuard(cells.Cells[0], nil, false, cli.CellList{})
	var buf1, buf2 bytes.Buffer
	SaySelfGuard(&buf1, cells.Cells[0], work, decOff)
	SaySelfGuard(&buf2, cells.Cells[1], work, decOff)
	wantSentence := "a4sx's settings apply to all cells on this computer, including which program starts and where a saved model key is sent."
	if !strings.Contains(buf1.String(), "New: this cell may now change") || !strings.Contains(buf1.String(), wantSentence) {
		t.Fatalf("first notice mismatch:\n%s", buf1.String())
	}
	if buf2.Len() != 0 {
		t.Fatalf("second start on same computer should emit no notice, got:\n%s", buf2.String())
	}
}

func TestResolveSelfGuardReadsIPCSelfGuard(t *testing.T) {
	cell := cli.Cell{StoredCell: cli.StoredCell{Name: "cell01", InstanceID: "ins_1"}}
	dec := ResolveSelfGuard(cell, map[string]any{"version": 1, "ipc": map[string]any{"self_guard": true}}, false, cli.CellList{})
	if !dec.On || dec.Source != "config" || dec.CfgFilesFree() {
		t.Fatalf("ipc.self_guard=true: got %+v, want On=true Source=config CfgFilesFree=false", dec)
	}
	decOff := ResolveSelfGuard(cell, map[string]any{"version": 1, "ipc": map[string]any{"self_guard": false}}, false, cli.CellList{})
	if decOff.On || !decOff.CfgFilesFree() {
		t.Fatalf("ipc.self_guard=false: got %+v, want On=false CfgFilesFree=true", decOff)
	}
}

func TestSaySelfGuardTTYCheck(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))

	origIsTTY := isTTY
	t.Cleanup(func() { isTTY = origIsTTY })

	cell := cli.Cell{StoredCell: cli.StoredCell{Name: "cell01", InstanceID: "ins_1"}}
	decOff := ResolveSelfGuard(cell, nil, false, cli.CellList{})
	marker := filepath.Join(cli.StateA4sx(), selfGuardNoticeFile)

	// (1) Non-TTY: must print nothing and must NOT write self-guard-notice.json
	isTTY = func(io.Writer) bool { return false }
	var nonTTYBuf bytes.Buffer
	SaySelfGuard(&nonTTYBuf, cell, home, decOff)
	if nonTTYBuf.Len() != 0 {
		t.Fatalf("non-TTY printed notice: %q", nonTTYBuf.String())
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("non-TTY wrote %s (err=%v)", marker, err)
	}

	// (2) Subsequent TTY run: must print the notice once and write self-guard-notice.json
	isTTY = func(io.Writer) bool { return true }
	var ttyBuf1 bytes.Buffer
	SaySelfGuard(&ttyBuf1, cell, home, decOff)
	if !strings.Contains(ttyBuf1.String(), "New: this cell may now change") {
		t.Fatalf("first TTY run did not print notice: %q", ttyBuf1.String())
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("first TTY run did not write %s: %v", marker, err)
	}

	// (3) Second TTY run: must not repeat
	var ttyBuf2 bytes.Buffer
	SaySelfGuard(&ttyBuf2, cell, home, decOff)
	if ttyBuf2.Len() != 0 {
		t.Fatalf("second TTY run repeated notice: %q", ttyBuf2.String())
	}
}
