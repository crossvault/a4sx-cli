//go:build windows

package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWave55ReadTaskFileRefusesJunction(t *testing.T) {
	base := t.TempDir()
	tasksDir := filepath.Join(base, "Tasks")
	targetDir := filepath.Join(base, "target")
	if err := os.MkdirAll(tasksDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatalf("GetSystemDirectory: %v", err)
	}
	junc := filepath.Join(tasksDir, "a4sx-watchdog")
	out, err := exec.Command(filepath.Join(sysDir, "cmd.exe"), "/c", "mklink", "/J", junc, targetDir).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(junc) })

	r := &winTaskRunner{taskFileDir: tasksDir}
	if got := r.readTaskFile(`\a4sx-watchdog`); got != nil {
		t.Fatalf("expected nil when task path is a Windows junction, got %d bytes", len(got))
	}
}
