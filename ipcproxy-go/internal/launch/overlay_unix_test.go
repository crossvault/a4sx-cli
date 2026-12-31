//go:build !windows

package launch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func mkTestDirLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("os.Symlink(%q, %q): %v", target, link, err)
	}
}

func setupOverlayTestEnv(t *testing.T) (user, state string) {
	t.Helper()
	tmp := t.TempDir()
	user, state = filepath.Join(tmp, "user-claude"), filepath.Join(tmp, "state")
	_ = os.MkdirAll(filepath.Join(user, "projects"), 0o700)
	_ = os.MkdirAll(state, 0o700)
	_ = os.WriteFile(filepath.Join(user, "settings.json"), []byte(`{"theme":"dark"}`), 0o600)
	t.Setenv("CLAUDE_CONFIG_DIR", user)
	t.Setenv("XDG_STATE_HOME", state)
	rt, err := mkShortRuntimeDir()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(rt) })
	t.Setenv("XDG_RUNTIME_DIR", rt)
	return user, state
}

func TestSuRootSymlinkLoopPreservesDenies(t *testing.T) {
	// B1 regression: when suRoot ($XDG_DATA_HOME/a4sx) is a symlink to itself, realPath
	// must return the partly resolved path (never ""), keeping <data>/a4sx denies intact
	// and never emitting Edit(/), Edit(//**), or "" in denyWrite.
	dataHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dataHome)
	loop := filepath.Join(dataHome, "a4sx")
	if err := os.Symlink("a4sx", loop); err != nil {
		t.Fatal(err)
	}
	ov, cwd := t.TempDir(), t.TempDir()
	obj, err := RenderSettings(SettingsOptions{
		Overlay: ov, Name: "cell01", Island: "isl-123456",
		Port: 43210, Secret: "sec", Sandbox: true, Cwd: cwd, Mesh: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(FormatSettingsJSON(obj)), &doc); err != nil {
		t.Fatal(err)
	}
	toStrs := func(v any) []string {
		arr, _ := v.([]any)
		out := make([]string, len(arr))
		for i, x := range arr {
			out[i], _ = x.(string)
		}
		return out
	}
	deny := toStrs(doc["permissions"].(map[string]any)["deny"])
	denyWrite := toStrs(doc["sandbox"].(map[string]any)["filesystem"].(map[string]any)["denyWrite"])

	wantLoop := filepath.Join(realPath(dataHome), "a4sx")
	if !slices.Contains(deny, "Edit(/"+wantLoop+")") || !slices.Contains(deny, "Edit(/"+wantLoop+"/**)") {
		t.Fatalf("missing <data>/a4sx Edit denies on suRoot loop: wantLoop=%s loop=%s", wantLoop, loop)
	}
	if !slices.Contains(denyWrite, wantLoop) {
		t.Fatalf("missing <data>/a4sx in sandbox.filesystem.denyWrite on suRoot loop: wantLoop=%s", wantLoop)
	}
	for _, bad := range []string{"Edit(/)", "Edit(//**)"} {
		if slices.Contains(deny, bad) {
			t.Fatalf("must never emit %q on symlink loop", bad)
		}
	}
	if slices.Contains(denyWrite, "") {
		t.Fatalf("must never emit empty string in denyWrite on symlink loop")
	}
}

func TestOverlayForeignSymlinkRefused(t *testing.T) {
	// S4(a): foreign symlinks in the overlay (both named like an overlay link and unknown) are refused.
	setupOverlayTestEnv(t)
	res, err := SetupOverlay("a", "aid_a", "aaaa1111", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	_ = os.Remove(filepath.Join(res.Overlay, "skills"))
	if err := os.Symlink(outside, filepath.Join(res.Overlay, "skills")); err != nil {
		t.Fatal(err)
	}
	if _, err := SetupOverlay("a", "aid_a", "aaaa1111", t.TempDir()); err == nil || !strings.Contains(err.Error(), "did not make") {
		t.Fatalf("foreign skills link accepted: %v", err)
	}
	_ = os.Remove(filepath.Join(res.Overlay, "skills"))
	if err := os.Symlink(outside, filepath.Join(res.Overlay, "evil")); err != nil {
		t.Fatal(err)
	}
	if _, err := SetupOverlay("a", "aid_a", "aaaa1111", t.TempDir()); err == nil || !strings.Contains(err.Error(), "did not make") {
		t.Fatalf("foreign evil link accepted: %v", err)
	}
}

func TestOverlayClaudeJSONSymlinkNotWrittenThrough(t *testing.T) {
	// S4(a): planted .claude.json symlink is refused and its target is never modified.
	setupOverlayTestEnv(t)
	res, err := SetupOverlay("b", "aid_b", "bbbb2222", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim.json")
	_ = os.WriteFile(victim, []byte(`{"keep":"me"}`), 0o600)
	oj := filepath.Join(res.Overlay, ".claude.json")
	_ = os.Remove(oj)
	_ = os.Symlink(victim, oj)
	if _, err := SetupOverlay("b", "aid_b", "bbbb2222", t.TempDir()); err == nil || !strings.Contains(err.Error(), "did not make") {
		t.Fatalf("planted .claude.json link not refused: %v", err)
	}
	if b, _ := os.ReadFile(victim); string(b) != `{"keep":"me"}` {
		t.Fatalf("wrote through planted .claude.json link: %q", b)
	}
}

func TestOverlayUnparseableCellFileKept(t *testing.T) {
	// S4(b): cell's own non-JSON file where a link belongs is refused and never overwritten.
	user, _ := setupOverlayTestEnv(t)
	_ = os.WriteFile(filepath.Join(user, "keybindings.json"), []byte(`[]`), 0o600)
	res, err := SetupOverlay("c", "aid_c", "cccc3333", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	kb := filepath.Join(res.Overlay, "keybindings.json")
	_ = os.Remove(kb)
	_ = os.WriteFile(kb, []byte("not json, cell data"), 0o600)
	if _, err := SetupOverlay("c", "aid_c", "cccc3333", t.TempDir()); err == nil || !strings.Contains(err.Error(), "real file") {
		t.Fatalf("expected refusal for real file with content, got %v", err)
	}
	if b, _ := os.ReadFile(kb); string(b) != "not json, cell data" {
		t.Fatalf("cell data overwritten: %q", b)
	}
}

func TestOverlayClaudeJSONReadErrorNotOverwritten(t *testing.T) {
	// S4(c): if overlay/.claude.json cannot be read (e.g. EACCES), SetupOverlay fails and never overwrites it.
	if os.Getuid() == 0 {
		t.Skip("root ignores 0000 permissions")
	}
	setupOverlayTestEnv(t)
	res, err := SetupOverlay("d", "aid_d", "dddd4444", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	oj := filepath.Join(res.Overlay, ".claude.json")
	_ = os.WriteFile(oj, []byte(`{"precious":true}`), 0o600)
	if err := os.Chmod(oj, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(oj, 0o600) })
	if _, err := SetupOverlay("d", "aid_d", "dddd4444", t.TempDir()); err == nil {
		t.Fatal("expected SetupOverlay error when overlay .claude.json is unreadable")
	}
	_ = os.Chmod(oj, 0o600)
	if b, _ := os.ReadFile(oj); string(b) != `{"precious":true}` {
		t.Fatalf("unreadable .claude.json was overwritten: %q", b)
	}
}

func TestOverlayClaudeJSONTooLargeNotOverwritten(t *testing.T) {
	// N-a: works even as root (uid 0): a >64 MiB .claude.json triggers cli.ErrTooLong on
	// ReadRegularNoFollow, so SetupOverlay must fail and never overwrite the existing file.
	setupOverlayTestEnv(t)
	res, err := SetupOverlay("e", "aid_e", "eeee5555", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	oj := filepath.Join(res.Overlay, ".claude.json")
	f, err := os.OpenFile(oj, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate((64 << 20) + 16); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := SetupOverlay("e", "aid_e", "eeee5555", t.TempDir()); err == nil {
		t.Fatal("expected SetupOverlay error when overlay .claude.json exceeds 64 MiB limit")
	}
	fi, err := os.Stat(oj)
	if err != nil || fi.Size() != (64<<20)+16 {
		t.Fatalf("oversized .claude.json was overwritten: size=%d err=%v", fi.Size(), err)
	}
}
