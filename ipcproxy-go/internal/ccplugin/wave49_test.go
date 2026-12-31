//go:build windows

package ccplugin

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRunHookModeRefusesWindowsJunction(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_STATE_HOME", tmp)
	t.Setenv("LOCALAPPDATA", tmp)

	attachDir := filepath.Join(tmp, "a4sx", "attach")
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatalf("mkdir attachDir: %v", err)
	}
	victim := filepath.Join(tmp, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatalf("mkdir victim: %v", err)
	}
	modesLink := filepath.Join(attachDir, modesDirName)
	cmd := exec.Command("cmd", "/c", "mklink", "/J", modesLink, victim)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(modesLink) })

	runHookMode(map[string]any{
		"session_id":      "sess-wave49",
		"permission_mode": "default",
	})

	entries, err := os.ReadDir(victim)
	if err != nil {
		t.Fatalf("readdir victim: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected no files written through junction, got %d", len(entries))
	}
}

func TestHookModeFileEquals(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "sess.json")
	payload := `{"v": 1, "perm_mode": "default", "session_id": "s1"}`
	if hookModeFileEquals(p, payload) {
		t.Fatal("missing file should not match")
	}
	if err := os.WriteFile(p, []byte(payload), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if !hookModeFileEquals(p, payload) {
		t.Fatal("exact match should return true")
	}
	if hookModeFileEquals(p, `{"v": 1, "perm_mode": "plan", "session_id": "s1"}`) {
		t.Fatal("mismatched content should return false")
	}
	if hookModeFileEquals(p, payload+"x") {
		t.Fatal("mismatched length should return false")
	}
}
