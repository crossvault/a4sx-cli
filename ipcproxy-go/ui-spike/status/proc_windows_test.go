//go:build windows

package status

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsSystemBinaryPaths(t *testing.T) {
	exp, err := windowsExplorerPath()
	if err != nil {
		t.Fatalf("windowsExplorerPath: %v", err)
	}
	if !filepath.IsAbs(exp) || !strings.EqualFold(filepath.Base(exp), "explorer.exe") {
		t.Fatalf("unexpected explorer path: %q", exp)
	}
	if st, err := os.Stat(exp); err != nil || !st.Mode().IsRegular() {
		t.Fatalf("expected %q to exist as a regular file: err=%v", exp, err)
	}

	rdll, err := windowsRundll32Path()
	if err != nil {
		t.Fatalf("windowsRundll32Path: %v", err)
	}
	if !filepath.IsAbs(rdll) || !strings.EqualFold(filepath.Base(rdll), "rundll32.exe") {
		t.Fatalf("unexpected rundll32 path: %q", rdll)
	}
	if !strings.EqualFold(filepath.Base(filepath.Dir(rdll)), "system32") {
		t.Fatalf("expected rundll32 in System32, got %q", rdll)
	}
	if st, err := os.Stat(rdll); err != nil || !st.Mode().IsRegular() {
		t.Fatalf("expected %q to exist as a regular file: err=%v", rdll, err)
	}
}
