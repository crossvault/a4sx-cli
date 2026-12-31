package fsx

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicJSONCleansTempOnReplaceError(t *testing.T) {
	dir := t.TempDir()
	// Make the target an existing non-empty directory so atomic rename/replace fails.
	target := filepath.Join(dir, "state.json")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AtomicJSON(target, `{"ok":true}`); err == nil {
		t.Fatal("expected AtomicJSON to fail when target is a directory")
	}
	matches, err := filepath.Glob(filepath.Join(dir, "state.json.*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("expected temp files to be removed on error, found: %v", matches)
	}
}

func TestWritePrivateReplaceRoundTripAndCleanup(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "state.json")
	tmp := target + ".tmp"
	if err := WritePrivateReplace(tmp, target, `{"v":1}`); err != nil {
		t.Fatalf("WritePrivateReplace failed: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"v":1}` {
		t.Fatalf("got %q, want %q", string(got), `{"v":1}`)
	}
	if _, err := os.Lstat(tmp); !os.IsNotExist(err) {
		t.Fatalf("expected tmp file to be gone, stat err=%v", err)
	}
}
