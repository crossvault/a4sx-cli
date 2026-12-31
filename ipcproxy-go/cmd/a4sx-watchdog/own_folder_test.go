package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

// The watchdog that starts from the folder given with `install --dir` reads the record there, not the default folder's.
func TestWatchdogStartsForItsOwnFoldersRecord(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("the LaunchAgent decides there, wherever the program is")
	}
	root := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"} {
		t.Setenv(k, filepath.Join(root, strings.ToLower(k)))
	}
	own := filepath.Join(root, "own")
	exe := filepath.Join(own, "a4sx-watchdog"+filepath.Ext(install.ExeName()))
	if out, err := exec.Command("go", "build", "-o", exe, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	def, err := install.DefaultInstallDir()
	if err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{true, false} {
		for dir, set := range map[string]bool{own: on, def: !on} {
			m := &install.Manifest{V: install.ManifestVersion, InstallDir: dir, ExePath: filepath.Join(dir, install.ExeName())}
			if set {
				m.ScheduledTask = "\\a4sx\\host-watchdog-1009"
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := install.WriteManifest(filepath.Join(dir, install.ManifestFileName), m); err != nil {
				t.Fatal(err)
			}
		}
		log := orchestrator.DefaultWatchdogLogPath()
		_ = os.Remove(log)
		out, err := exec.Command(exe, "--once").CombinedOutput()
		wantRC := 0
		if !on {
			wantRC = autostartDisabledExitCode(runtime.GOOS)
		}
		if wantRC == 0 {
			if err != nil {
				t.Fatalf("%v %s", err, out)
			}
		} else {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != wantRC {
				t.Fatalf("expected exit %d, got err=%v out=%s", wantRC, err, out)
			}
		}
		text, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		if off := strings.Contains(string(text), "watchdog: autostart_disabled"); off == on {
			t.Errorf("autostart on in the own folder's record: %v, and the watchdog wrote %q", on, text)
		}
	}
}
