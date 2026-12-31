package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// BeforeStart is asked after "not served here" and before anything is locked, fetched or changed.
func TestBeforeStartStopsTheUpdate(t *testing.T) {
	old := allowUnservedForTest
	t.Cleanup(func() { allowUnservedForTest = old })
	dir := t.TempDir()
	exe := filepath.Join(dir, "a4sx")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	stop, asked := errors.New("stop"), 0
	opts := Options{BaseURL: "https://a4sx.invalid", ExePath: exe, CurrentVersion: "1.0.3", GOOS: "darwin", GOARCH: "arm64",
		BeforeStart: func() error { asked++; return stop }}

	allowUnservedForTest = false
	if _, err := Run(context.Background(), opts); !errors.Is(err, ErrPlatformNotServed) || asked != 0 {
		t.Fatalf("%v, asked %d times", err, asked)
	}
	allowUnservedForTest = true
	if _, err := Run(context.Background(), opts); !errors.Is(err, stop) || asked != 1 {
		t.Fatalf("%v, asked %d times", err, asked)
	}
	entries, err := os.ReadDir(dir)
	raw, rerr := os.ReadFile(exe)
	if err != nil || rerr != nil || len(entries) != 1 || string(raw) != "old" {
		t.Fatalf("changed: %v, %q, %v, %v", entries, raw, err, rerr)
	}
}
