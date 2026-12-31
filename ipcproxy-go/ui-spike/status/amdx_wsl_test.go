package status

import (
	"path/filepath"
	"testing"
)

func TestValidateExeSecurityRejectsExeOnNonWindows(t *testing.T) {
	dir := t.TempDir()
	for _, goos := range []string{"linux", "darwin"} {
		for _, cand := range []string{
			filepath.Join(dir, "a4sx.exe"),
			filepath.Join(dir, "a4sx.EXE"),
			filepath.Join(dir, "A4SX.Exe"),
			"/mnt/c/Users/test/AppData/Local/Programs/a4sx/native/a4sx.exe",
			"/mnt/c/Users/test/AppData/Local/Programs/a4sx/native/A4SX.EXE",
		} {
			if got, ok := validateExeSecurity(cand, goos); ok || got != "" {
				t.Fatalf("validateExeSecurity(%q, %q) = (%q, %v), want (\"\", false)", cand, goos, got, ok)
			}
		}
	}
	// On Windows, a non-.exe binary must still be rejected.
	if got, ok := validateExeSecurity(filepath.Join(dir, "a4sx"), "windows"); ok || got != "" {
		t.Fatalf("validateExeSecurity(non-.exe, \"windows\") = (%q, %v), want (\"\", false)", got, ok)
	}
}
