package cursorplugin

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWave36ResolveTargetWindowsCaseInsensitiveRootDir(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows case-insensitive path test")
	}
	home := filepath.Clean(t.TempDir())
	cfg := filepath.Join(home, ".cursor", "mcp.json")
	altHome := strings.ToLower(home[:1]) + home[1:]
	if altHome == home {
		altHome = strings.ToUpper(home[:1]) + home[1:]
	}
	altCfg := strings.ToUpper(cfg[:1]) + strings.ToLower(cfg[1:])

	tgt := resolveTarget(altHome, altCfg, "", "", "", nil, nil)
	if tgt.RootDir == "" {
		t.Fatalf("expected RootDir to be set for case-differing Windows home=%q cfg=%q, got empty", altHome, altCfg)
	}
	if !strings.EqualFold(tgt.RootDir, home) {
		t.Fatalf("RootDir = %q, want case-insensitive match to %q", tgt.RootDir, home)
	}
}
