//go:build windows

package mcpplugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelWithinAndCheckNoSymlinkChainCaseVariantWindows(t *testing.T) {
	rel, ok := relWithin(`C:\Users\Alice`, `c:\users\alice\.cursor\mcp.json`)
	if !ok || rel != `.cursor\mcp.json` {
		t.Fatalf("relWithin = (%q, %v), want (%q, true)", rel, ok, `.cursor\mcp.json`)
	}
	if _, ok := relWithin(`C:\Users\Alice`, `c:\users\alice2\.cursor\mcp.json`); ok {
		t.Fatal("sibling prefix must not match")
	}

	tmp := t.TempDir()
	cfgDir := filepath.Join(tmp, "SubDir")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	cfg := filepath.Join(cfgDir, "mcp.json")
	if err := CheckParentChainNoSymlink(cfg, strings.ToLower(tmp)); err != nil {
		t.Fatalf("CheckParentChainNoSymlink failed on case-variant stopAt: %v", err)
	}
	if err := CheckParentChainNoSymlink(cfg, strings.ToUpper(tmp)); err != nil {
		t.Fatalf("CheckParentChainNoSymlink failed on uppercase stopAt: %v", err)
	}
}
