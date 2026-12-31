package launch

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func withTTY(t *testing.T, v bool) {
	t.Helper()
	orig := isTTY
	isTTY = func(io.Writer) bool { return v }
	t.Cleanup(func() { isTTY = orig })
}

func TestShowOnceAutoAllowWarning(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	cwd := t.TempDir()
	overlay := t.TempDir()

	cellA := &cli.Cell{StoredCell: cli.StoredCell{Name: "worker1", MeshID: "msh_alpha1", MeshName: "alpha-mesh"}}
	cellB := &cli.Cell{StoredCell: cli.StoredCell{Name: "worker2", MeshID: "msh_beta2", MeshName: "beta-mesh"}}
	bypassOpts := &Options{Passthrough: []string{"--permission-mode", "bypassPermissions"}}

	// Non-TTY does NOT consume the marker.
	withTTY(t, false)
	var nonTTY bytes.Buffer
	stBypass := resolveAutoAllow(bypassOpts, cellA, nil, true, cwd, overlay)
	sayAutoAllowNotice(&nonTTY, stBypass, true, cellA, cwd, nil)
	if nonTTY.Len() == 0 {
		t.Fatal("expected warning output on non-TTY writer")
	}
	marker := shownWarningsPath()
	if _, err := os.Lstat(marker); err == nil {
		t.Fatalf("non-TTY call must not create marker %s", marker)
	}

	// First TTY start shows warning and writes 0600 marker.
	withTTY(t, true)
	var buf1 bytes.Buffer
	sayAutoAllowNotice(&buf1, stBypass, true, cellA, cwd, nil)
	if buf1.Len() == 0 || !strings.Contains(buf1.String(), "without asking you first") {
		t.Fatalf("first TTY call missing warning, got %q", buf1.String())
	}
	fi, err := os.Lstat(marker)
	if err != nil {
		t.Fatalf("expected marker file %s: %v", marker, err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("marker mode = %o; want 0600", fi.Mode().Perm())
	}

	// Second TTY start with same mesh + setting suppresses warning.
	var buf2 bytes.Buffer
	sayAutoAllowNotice(&buf2, stBypass, true, cellA, cwd, nil)
	if buf2.Len() != 0 {
		t.Fatalf("second TTY call should suppress warning, got %q", buf2.String())
	}

	// Different mesh shows warning again once.
	var bufMesh1, bufMesh2 bytes.Buffer
	sayAutoAllowNotice(&bufMesh1, stBypass, true, cellB, cwd, nil)
	if bufMesh1.Len() == 0 {
		t.Fatal("changing mesh should show warning again")
	}
	sayAutoAllowNotice(&bufMesh2, stBypass, true, cellB, cwd, nil)
	if bufMesh2.Len() != 0 {
		t.Fatalf("second TTY call for beta mesh should suppress warning, got %q", bufMesh2.String())
	}

	// Different setting on alpha mesh shows warning again once.
	stExplicit := resolveAutoAllow(&Options{AutoAllowIPC: true, Passthrough: []string{"--permission-mode", "bypassPermissions"}}, cellA, nil, true, cwd, overlay)
	var bufSet1, bufSet2 bytes.Buffer
	sayAutoAllowNotice(&bufSet1, stExplicit, true, cellA, cwd, nil)
	if bufSet1.Len() == 0 {
		t.Fatal("changing setting should show warning again")
	}
	sayAutoAllowNotice(&bufSet2, stExplicit, true, cellA, cwd, nil)
	if bufSet2.Len() != 0 {
		t.Fatalf("second TTY call for changed setting should suppress warning, got %q", bufSet2.String())
	}

	// Writes-asked line is also show-once per mesh.
	cfg := map[string]any{"ipc": map[string]any{IpcWritesKey: false}}
	var bufWA1, bufWA2 bytes.Buffer
	sayAutoAllowNotice(&bufWA1, stExplicit, true, cellA, cwd, cfg)
	if !strings.Contains(bufWA1.String(), "Shell commands (Bash) are not covered.") {
		t.Fatalf("expected writes-asked warning on first call, got %q", bufWA1.String())
	}
	sayAutoAllowNotice(&bufWA2, stExplicit, true, cellA, cwd, cfg)
	if bufWA2.Len() != 0 {
		t.Fatalf("expected writes-asked warning suppressed on second call, got %q", bufWA2.String())
	}
}

func TestShowOnceFailSafe(t *testing.T) {
	withTTY(t, true)

	t.Run("corrupt_json_shows_warning", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
		if err := cli.EnsurePrivateDir(cli.StateA4sx(), cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(shownWarningsPath(), []byte("{not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if !EmitWarningOnce(&buf, "cc_auto_allow|msh_a|default:bypassPermissions", "warn!") {
			t.Fatal("expected corrupt JSON to fail-safe and show warning")
		}
		if !strings.Contains(buf.String(), "warn!") {
			t.Fatalf("unexpected output: %q", buf.String())
		}
	})

	t.Run("bad_schema_shows_warning", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
		if err := cli.EnsurePrivateDir(cli.StateA4sx(), cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(shownWarningsPath(), []byte(`{"v":99,"shown":{"k":1}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if ShownWarningSeen("k") {
			t.Fatal("bad schema must not suppress warning")
		}
	})

	t.Run("symlink_fails_safe_and_is_not_clobbered", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink test unix only")
		}
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
		if err := cli.EnsurePrivateDir(cli.StateA4sx(), cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(home, "victim.json")
		if err := os.WriteFile(target, []byte(`{"v":1,"shown":{"k":1}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, shownWarningsPath()); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if !EmitWarningOnce(&buf, "k", "warn!") {
			t.Fatal("symlink must fail-safe and emit warning")
		}
		if err := MarkShownWarning("k2"); err == nil {
			t.Fatal("MarkShownWarning must refuse to overwrite symlink")
		}
		if raw, _ := os.ReadFile(target); strings.Contains(string(raw), "k2") {
			t.Fatal("symlink target must not be modified")
		}
	})

	t.Run("unreadable_or_unwritable_shows_again", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod test requires non-root unix")
		}
		// Case 1: read-only directory -> write fails -> warning shown again.
		home1 := t.TempDir()
		t.Setenv("HOME", home1)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home1, "state"))
		dir1 := cli.StateA4sx()
		if err := cli.EnsurePrivateDir(dir1, cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir1, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir1, 0o700) })
		var b1, b2 bytes.Buffer
		if !EmitWarningOnce(&b1, "cc_auto_allow|msh_a|default:bypassPermissions", "warn1") {
			t.Fatal("first call should emit")
		}
		if !EmitWarningOnce(&b2, "cc_auto_allow|msh_a|default:bypassPermissions", "warn2") {
			t.Fatal("second call after failed write must show warning again")
		}

		// Case 2: unreadable marker file (0000) -> never suppresses and is not overwritten.
		home2 := t.TempDir()
		t.Setenv("HOME", home2)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home2, "state"))
		dir2 := cli.StateA4sx()
		if err := cli.EnsurePrivateDir(dir2, cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		mp := shownWarningsPath()
		if err := os.WriteFile(mp, []byte(`{"v":1,"shown":{"k":1}}`), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(mp, 0o600) })
		var b3 bytes.Buffer
		if !EmitWarningOnce(&b3, "k", "warn3") {
			t.Fatal("unreadable marker must fail-safe and show warning")
		}
		if err := MarkShownWarning("k2"); err == nil {
			t.Fatal("MarkShownWarning must refuse to overwrite unreadable marker")
		}
	})

	t.Run("cross_cli_python_marker_suppresses_go", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
		if err := cli.EnsurePrivateDir(cli.StateA4sx(), cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		key := ShownWarningKey("cc_auto_allow", WarningMeshKey("msh_shared1", "shared"), "default:bypassPermissions")
		raw, _ := json.Marshal(map[string]any{"v": 1, "shown": map[string]int{key: 1}})
		if err := cli.WritePrivate(shownWarningsPath(), raw); err != nil {
			t.Fatal(err)
		}
		cell := &cli.Cell{StoredCell: cli.StoredCell{Name: "w1", MeshID: "msh_shared1", MeshName: "shared"}}
		st := autoAllowState{Active: true, Default: true, Mode: "bypassPermissions"}
		var buf bytes.Buffer
		sayAutoAllowNotice(&buf, st, true, cell, home, nil)
		if buf.Len() != 0 {
			t.Fatalf("expected marker written by Python to suppress Go warning, got %q", buf.String())
		}
	})
}
