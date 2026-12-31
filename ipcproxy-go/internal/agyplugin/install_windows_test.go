//go:build windows

package agyplugin

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func daclSDDL(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	return sd.String()
}

func TestInstallPreservesPreExistingParentDACLWindows(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	exe := makeFakeExe(t, tmp)

	// 1. Default path: pre-existing ~/.gemini, ~/.gemini/config, ~/.gemini/config/plugins DACLs MUST stay unchanged (B1).
	parents := []string{
		filepath.Join(home, ".gemini"),
		filepath.Join(home, ".gemini", "config"),
		filepath.Join(home, ".gemini", "config", "plugins"),
	}
	before := make(map[string]string, len(parents))
	for _, p := range parents {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		before[p] = daclSDDL(t, p)
	}
	if _, err := InstallAntigravity(InstallOpts{HomeDir: home, ExePath: exe}); err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	for _, p := range parents {
		if after := daclSDDL(t, p); after != before[p] {
			t.Fatalf("B1 Windows regression: pre-existing parent %s DACL changed:\nbefore: %s\nafter:  %s", p, before[p], after)
		}
	}

	// 2. Explicit --plugin-root under pre-existing ~/Documents: ~/Documents DACL MUST stay unchanged.
	docsDir := filepath.Join(home, "Documents")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	docsBefore := daclSDDL(t, docsDir)
	customRoot := filepath.Join(docsDir, "sub", "a4sx-mesh")
	if _, err := InstallAntigravity(InstallOpts{HomeDir: home, PluginRoot: customRoot, ExePath: exe}); err != nil {
		t.Fatalf("InstallAntigravity customRoot: %v", err)
	}
	if docsAfter := daclSDDL(t, docsDir); docsAfter != docsBefore {
		t.Fatalf("B1 Windows regression: pre-existing ~/Documents DACL changed:\nbefore: %s\nafter:  %s", docsBefore, docsAfter)
	}
}
