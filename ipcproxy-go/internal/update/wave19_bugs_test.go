package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReplaceAndVerifyRollsBackWhenDefaultFailedLocked(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows file-locking test")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "a4sx.exe")
	staged := filepath.Join(dir, "a4sx.exe.staged")
	defaultFailed := exe + failedSuffix

	if err := os.WriteFile(exe, []byte("old-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("bad-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(defaultFailed, []byte("locked-old-failed"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Open defaultFailed without FILE_SHARE_DELETE so os.Remove and os.Rename onto it fail.
	f, err := os.OpenFile(defaultFailed, os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	_, err = ReplaceAndVerify(exe, staged, func(_ context.Context, _ string) error {
		return errors.New("boom")
	}, 5*time.Second)
	re, ok := IsRollbackError(err)
	if !ok {
		t.Fatalf("expected RollbackError, got %v", err)
	}
	if re.RestoreErr != nil {
		t.Fatalf("expected clean rollback restore even with locked .failed, got RestoreErr=%v", re.RestoreErr)
	}
	if !strings.HasPrefix(re.FailedPath, defaultFailed+"-") {
		t.Fatalf("expected unique fallback failed path starting with %s-, got %s", defaultFailed, re.FailedPath)
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "old-bin" {
		t.Fatalf("expected restored old-bin, got %q", string(got))
	}
}
