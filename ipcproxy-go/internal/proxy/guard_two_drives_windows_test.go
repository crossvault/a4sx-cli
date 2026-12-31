package proxy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const guardDrivesEnv = "A4SX_GO_TEST_GUARD_DRIVES"

// TestGuardTwoDrivesHelper is the child of TestGuardStartsWithClaudeCodeOnAnotherDrive; on its own it does nothing.
func TestGuardTwoDrivesHelper(t *testing.T) {
	d := os.Getenv(guardDrivesEnv)
	if d == "" {
		t.Skip("child process only")
	}
	GuardIsolation(filepath.Join(d, "cfg"), filepath.Join(d, "run"), filepath.Join(d, "state"), "alice", nil)
	os.Stdout.WriteString("past the guard\n")
	os.Exit(0)
}

// Claude Code's folder (CLAUDE_CONFIG_DIR, or .claude in the profile) on another drive than a4sx' folders: the start
// goes on, as in Python's guard_isolation. On the same drive, and in the same folder, the answers stay what they were.
func TestGuardStartsWithClaudeCodeOnAnotherDrive(t *testing.T) {
	d, err := os.MkdirTemp("", "gd") // t.TempDir's name is too long for the socket path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	if d, err = filepath.EvalSymlinks(d); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"cfg", "run", "state", "home"} {
		if err := os.MkdirAll(filepath.Join(d, s), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for p, text := range map[string]string{filepath.Join(d, "cfg", OverlayMarker): "alice\n", filepath.Join(d, "run", HrunMarker): ""} {
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := ""
	for _, c := range "ZYXWVUTSRQPONMLKJIHGFE" {
		if _, err := os.Stat(string(c) + `:\`); err != nil && !strings.EqualFold(filepath.VolumeName(d), string(c)+":") {
			other = string(c) + ":"
			break
		}
	}
	if other == "" {
		t.Skip("no free drive letter")
	}
	home := filepath.Join(d, "home")
	for _, c := range []struct {
		name, claude, profile string
		exit                  int
	}{
		{"same drive", filepath.Join(d, "user-claude"), home, 0},
		{"CLAUDE_CONFIG_DIR on another drive", other + `\claude`, home, 0},
		{"profile on another drive", "", other + `\Users\a`, 0},
		{"both on another drive", other + `\claude`, other + `\Users\a`, 0},
		{"the same path on another drive", other + filepath.Join(d, "cfg")[2:], home, 0},
		{"Claude Code's own folder", filepath.Join(d, "cfg"), home, ExitGuard},
		{"Claude Code's own folder, profile on another drive", filepath.Join(d, "cfg"), other + `\Users\a`, ExitGuard},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestGuardTwoDrivesHelper$", "-test.count=1")
			cmd.Env = append(os.Environ(), guardDrivesEnv+"="+d, "CLAUDE_CONFIG_DIR="+c.claude, "USERPROFILE="+c.profile,
				"HOME="+c.profile, "XDG_RUNTIME_DIR=")
			out, _ := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != c.exit ||
				strings.Contains(string(out), "past the guard") != (c.exit == 0) {
				t.Fatalf("want exit %d, got %v: %s", c.exit, cmd.ProcessState, out)
			}
			if c.exit != 0 && !strings.Contains(string(out), filepath.Join(d, "cfg")) {
				t.Fatalf("the refusal doesn't name the folder: %s", out)
			}
		})
	}
}
