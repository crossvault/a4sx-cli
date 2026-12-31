package ccplugin

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func TestInstallClaudeCodePreservesRegisteredAndWindowsCase(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	exe := filepath.Join(tmp, "bin", "a4sx.exe")

	res1, err := InstallClaudeCode(InstallOptions{
		ExePath:  exe,
		StateDir: stateDir,
	})
	if err != nil {
		t.Fatalf("first InstallClaudeCode: %v", err)
	}

	// Mark the install record as registered, mimicking a successful `claude plugin install`.
	recPath := filepath.Join(res1.MarketplaceDir, pluginInstallFile)
	sumsObj := make(pyjson.Obj, 0, len(pluginFileOrder))
	for _, rel := range pluginFileOrder {
		sumsObj = append(sumsObj, pyjson.KV{K: rel, V: res1.Digests[rel]})
	}
	ver := effectivePluginVersion(resolveExePath(exe))
	rec := pyjson.Obj{
		{K: "v", V: 1},
		{K: "version", V: ver},
		{K: "exe", V: resolveExePath(exe)},
		{K: "sha256", V: sumsObj},
		{K: "registered", V: true},
	}
	if err := writeInstallRecord(recPath, rec); err != nil {
		t.Fatalf("writeInstallRecord: %v", err)
	}

	// 1. Same exe path -> AlreadyInstalled=true and registered=true is preserved.
	resSame, err := InstallClaudeCode(InstallOptions{
		ExePath:  exe,
		StateDir: stateDir,
	})
	if err != nil {
		t.Fatalf("same-exe InstallClaudeCode: %v", err)
	}
	if !resSame.AlreadyInstalled {
		t.Fatalf("expected AlreadyInstalled=true for registered same exe")
	}
	if after := readAttachJSON(recPath); after == nil || after["registered"] != true {
		t.Fatalf("expected registered=true preserved after same-exe install, got %#v", after)
	}

	// 2. On Windows, swapped drive/directory casing must still preserve registered=true.
	reExe := exe
	if runtime.GOOS == "windows" {
		if len(reExe) >= 2 && reExe[1] == ':' {
			reExe = strings.ToLower(reExe[:1]) + reExe[1:]
		}
		reExe = strings.Replace(reExe, `\bin\`, `\BIN\`, 1)
	}

	if _, err := InstallClaudeCode(InstallOptions{
		ExePath:  reExe,
		StateDir: stateDir,
	}); err != nil {
		t.Fatalf("swapped-case InstallClaudeCode: %v", err)
	}

	after := readAttachJSON(recPath)
	if after == nil || after["registered"] != true {
		t.Fatalf("expected registered=true to be preserved in %s, got %#v", recPath, after)
	}
}
