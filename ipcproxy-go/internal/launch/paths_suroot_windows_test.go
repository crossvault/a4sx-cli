//go:build windows

package launch

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestProtectedPathsWithGuardSuRootCaseInsensitive(t *testing.T) {
	tmp := t.TempDir()
	localAppData := filepath.Join(tmp, "LocalAppData")
	if err := os.MkdirAll(localAppData, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALAPPDATA", localAppData)
	t.Setenv("XDG_STATE_HOME", filepath.Join(tmp, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)

	su := evalSymlinksBestEffort(suRoot())
	cwd := filepath.Join(su, "work")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	// Flip ASCII case of the cwd prefix so it differs from suRoot() on Windows.
	swapped := swapDriveAndSubCase(cwd)
	if swapped == cwd {
		t.Skip("unable to create differently cased Windows path")
	}

	overlay := filepath.Join(tmp, "overlay")
	if err := os.MkdirAll(overlay, 0o700); err != nil {
		t.Fatal(err)
	}

	dirs, files, err := ProtectedPathsWithGuard(overlay, "cell1", "default", "", swapped, "", false, true, false)
	if err != nil {
		t.Fatalf("ProtectedPathsWithGuard: %v", err)
	}
	for _, d := range dirs {
		if strings.EqualFold(filepath.Clean(d), filepath.Clean(su)) {
			t.Fatalf("suRoot %q must not be denied wholesale when cwd %q is inside it (dirs=%v)", su, swapped, dirs)
		}
	}
	wantCopies := filepath.Join(su, SuCopiesDir)
	if !slices.ContainsFunc(dirs, func(d string) bool { return strings.EqualFold(filepath.Clean(d), filepath.Clean(wantCopies)) }) {
		t.Fatalf("expected %q in protected dirs, got %v", wantCopies, dirs)
	}
	wantLock := filepath.Join(su, SuLockFile)
	if !slices.ContainsFunc(files, func(f string) bool { return strings.EqualFold(filepath.Clean(f), filepath.Clean(wantLock)) }) {
		t.Fatalf("expected %q in protected files, got %v", wantLock, files)
	}
}

func swapDriveAndSubCase(p string) string {
	b := []byte(p)
	if len(b) >= 2 && b[1] == ':' {
		switch {
		case b[0] >= 'A' && b[0] <= 'Z':
			b[0] += 'a' - 'A'
		case b[0] >= 'a' && b[0] <= 'z':
			b[0] -= 'a' - 'A'
		}
	}
	return string(b)
}
