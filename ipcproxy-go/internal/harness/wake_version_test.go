package harness

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestProbeBinaryVersionRejectsRelativePath(t *testing.T) {
	dir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// Create a dummy executable-named file at a relative path; ProbeBinaryVersion must refuse it.
	rel := "fake-tool.exe"
	if err := os.WriteFile(filepath.Join(dir, rel), []byte("not-run"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"", "   ", rel, "./" + rel, `.\` + rel} {
		if got := ProbeBinaryVersion(context.Background(), input, nil); got != "" {
			t.Fatalf("ProbeBinaryVersion(%q) = %q, want empty string", input, got)
		}
	}
}
