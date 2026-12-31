package updatejournal

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenAsidesMatchesCaseInsensitivelyOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows case-insensitive filename test")
	}
	dir := t.TempDir()
	v1Path := filepath.Join(dir, "update-state.json")
	asideName := strings.ToUpper("update-state.json") + ".damaged-20260101T000000Z-deadbeef.open"
	asidePath := filepath.Join(dir, asideName)
	if err := os.WriteFile(asidePath, []byte(`{"state":"pending_verify"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := openAsides(v1Path)
	if err != nil {
		t.Fatalf("openAsides: %v", err)
	}
	if len(got) != 1 || filepath.Base(got[0]) != asideName {
		t.Fatalf("expected [%s], got %v", asideName, got)
	}
}
