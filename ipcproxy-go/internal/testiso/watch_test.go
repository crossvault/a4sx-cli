package testiso

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The watch sees what a run leaves, changes or removes, and leaves an island with a running proxy alone.
func TestWatchSeesWhatARunLeaves(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("nothing is watched on Windows")
	}
	reg, agents := t.TempDir(), t.TempDir()
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(reg, "idle", "old.json"), "{}")
	write(filepath.Join(reg, "idle", "gone.json"), "{}")
	write(filepath.Join(reg, "used", "me.json"), fmt.Sprintf(`{"pid":%d}`, os.Getpid()))
	write(filepath.Join(agents, "com.crossvault.a4sx.watchdog.plist"), "x")
	w := &Watched{out: io.Discard, registries: []string{reg}, files: []string{filepath.Join(agents, "com.crossvault.a4sx.*")}}
	w.before, w.live = w.state()
	if c := w.Changes(); len(c) != 0 || w.Verify(0) != 0 || w.Verify(3) != 3 {
		t.Fatalf("nothing changed, but: %v", c)
	}
	write(filepath.Join(reg, "used", "another-cell.json"), "{}")
	if c := w.Changes(); len(c) != 0 {
		t.Fatalf("a running cell's island: %v", c)
	}
	write(filepath.Join(reg, "idle", "old.json"), "{ }")
	write(filepath.Join(reg, "idle", "name-carol.lock"), "")
	write(filepath.Join(reg, "fresh", "bob.json"), "{}")
	for _, p := range []string{filepath.Join(reg, "idle", "gone.json"), filepath.Join(agents, "com.crossvault.a4sx.watchdog.plist")} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	got := strings.Join(w.Changes(), "\n")
	for _, want := range []string{"changed: " + reg + "/idle/old.json", "new: " + reg + "/idle/name-carol.lock", "new: " + reg + "/fresh",
		"new: " + reg + "/fresh/bob.json", "removed: " + reg + "/idle/gone.json", "removed: " + agents + "/com.crossvault.a4sx.watchdog.plist"} {
		if !strings.Contains(got, want) {
			t.Errorf("not seen: %s\nin:\n%s", want, got)
		}
	}
	if w.Verify(0) != 1 {
		t.Error("a run that changed real folders is green")
	}
}
