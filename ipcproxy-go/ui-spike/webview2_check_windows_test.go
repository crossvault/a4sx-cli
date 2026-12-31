//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestExtractWebView2DirVersionReturnsOutdatedVersion(t *testing.T) {
	tmp := t.TempDir()
	oldDir := filepath.Join(tmp, "85.0.500.0")
	if err := os.Mkdir(oldDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ver, ok := extractWebView2DirVersion(oldDir, os.Stat)
	if !ok || ver != "85.0.500.0" {
		t.Fatalf("outdated dir: got (%q, %v), want (%q, true)", ver, ok, "85.0.500.0")
	}

	orig := detectWebView2RuntimeFunc
	t.Cleanup(func() { detectWebView2RuntimeFunc = orig })
	detectWebView2RuntimeFunc = func() (string, bool) { return ver, ok }
	err := checkWebView2Runtime()
	if !errors.Is(err, ErrWebView2Missing) || !strings.Contains(err.Error(), "found unsupported version 85.0.500.0") {
		t.Fatalf("checkWebView2Runtime() = %v, want ErrWebView2Missing with 'found unsupported version 85.0.500.0'", err)
	}

	// Relative path must be rejected even if a matching directory exists on disk.
	if v, found := extractWebView2DirVersion("85.0.500.0", os.Stat); found || v != "" {
		t.Fatalf("relative path: got (%q, %v), want (\"\", false)", v, found)
	}

	// Missing directory and plain file return ("", false).
	if v, found := extractWebView2DirVersion(filepath.Join(tmp, "86.0.616.0"), os.Stat); found || v != "" {
		t.Fatalf("missing dir: got (%q, %v), want (\"\", false)", v, found)
	}
	plainFile := filepath.Join(tmp, "131.0.2903.86")
	if err := os.WriteFile(plainFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if v, found := extractWebView2DirVersion(plainFile, os.Stat); found || v != "" {
		t.Fatalf("plain file: got (%q, %v), want (\"\", false)", v, found)
	}

	// Existing non-version directories (e.g. EBWebView, Application) must NOT be treated as runtime versions.
	for _, badName := range []string{"EBWebView", "Application", "not-a-version"} {
		badDir := filepath.Join(tmp, badName)
		if err := os.Mkdir(badDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if v, found := extractWebView2DirVersion(badDir, os.Stat); found || v != "" {
			t.Fatalf("non-version dir %q: got (%q, %v), want (\"\", false)", badName, v, found)
		}
	}
}

func TestSelectWebView2RuntimePrefersSupportedOverOutdated(t *testing.T) {
	roots := []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER}
	guids := []string{"{GUID-A}", "{GUID-B}"}

	// Only outdated present -> returns actual outdated version.
	ver, ok := selectWebView2Runtime(roots, guids, func(root registry.Key, subKey string) (string, bool) {
		if root == registry.LOCAL_MACHINE && strings.HasSuffix(subKey, "{GUID-A}") {
			return "85.0.500.0", true
		}
		return "", false
	})
	if !ok || ver != "85.0.500.0" {
		t.Fatalf("only outdated: got (%q, %v), want (%q, true)", ver, ok, "85.0.500.0")
	}

	// Outdated in first channel + supported in second -> returns supported version.
	ver, ok = selectWebView2Runtime(roots, guids, func(root registry.Key, subKey string) (string, bool) {
		if root == registry.LOCAL_MACHINE && strings.HasSuffix(subKey, "{GUID-A}") {
			return "85.0.500.0", true
		}
		if root == registry.CURRENT_USER && strings.HasSuffix(subKey, "{GUID-B}") {
			return "131.0.2903.86", true
		}
		return "", false
	})
	if !ok || ver != "131.0.2903.86" {
		t.Fatalf("supported fallback: got (%q, %v), want (%q, true)", ver, ok, "131.0.2903.86")
	}

	// None present -> ("", false).
	ver, ok = selectWebView2Runtime(roots, guids, func(registry.Key, string) (string, bool) {
		return "", false
	})
	if ok || ver != "" {
		t.Fatalf("none present: got (%q, %v), want (\"\", false)", ver, ok)
	}
}
