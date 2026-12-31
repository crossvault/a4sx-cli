package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestDesktopAppCLICommandsAreAllRegistered scans ipcproxy-go/ui-spike for every CLI command the desktop app
// invokes and asserts that the native Go a4sx binary knows every one of them (so missing subcommands cannot
// silently degrade the app).
func TestDesktopAppCLICommandsAreAllRegistered(t *testing.T) {
	uiRoot := filepath.Join("..", "..", "ui-spike")
	topWords := map[string]bool{
		"mesh": true, "cell": true, "login": true, "logout": true, "update": true,
		"host-status": true, "orchestrate": true, "install": true, "uninstall": true,
		"launch": true, "plugin": true, "cc-plugin": true, "agy-plugin": true,
		"cd-plugin": true, "mcp-plugin": true, "--version": true,
		"__version-plain": true, "__watchdog-sha256": true,
	}
	// Explicitly documented Python-only fallback (gated by `if !a.IsNative()` in ui-spike/status/snapshot.go).
	pythonOnlyFallbacks := map[string]bool{
		"mesh flows": true,
	}

	sliceRe := regexp.MustCompile(`\[\]string\{([^}]+)\}`)
	callRe := regexp.MustCompile(`(?:snapshotJSONFn|a\.JSON|a\.Run)\([^)]+\)`)
	litRe := regexp.MustCompile(`"([^"]+)"`)

	checked := 0
	err := filepath.WalkDir(uiRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		txt := string(raw)
		checkLits := func(lits []string) {
			if len(lits) == 0 || !topWords[lits[0]] {
				return
			}
			checked++
			if lits[0] == "--version" {
				return
			}
			// Match longest command prefix (3, 2, or 1 words) against registered commands.
			maxK := 3
			if len(lits) < maxK {
				maxK = len(lits)
			}
			for k := maxK; k >= 1; k-- {
				cand := strings.Join(lits[:k], " ")
				if _, ok := commands[cand]; ok {
					return
				}
				if pythonOnlyFallbacks[cand] {
					return
				}
			}
			t.Errorf("%s invokes CLI command %v which is NOT registered in cmd/a4sx", path, lits)
		}
		for _, m := range sliceRe.FindAllStringSubmatch(txt, -1) {
			var lits []string
			for _, lm := range litRe.FindAllStringSubmatch(m[1], -1) {
				lits = append(lits, lm[1])
			}
			checkLits(lits)
		}
		for _, m := range callRe.FindAllString(txt, -1) {
			var lits []string
			for _, lm := range litRe.FindAllStringSubmatch(m, -1) {
				lits = append(lits, lm[1])
			}
			checkLits(lits)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", uiRoot, err)
	}
	if checked < 20 {
		t.Fatalf("expected to verify at least 20 app CLI invocations, only found %d", checked)
	}
}
