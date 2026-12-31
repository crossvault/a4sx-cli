package status

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDetectHarnessesDarwinMatrix verifies W6 cross-program detection and wake modes on macOS
// (pure Go, runs on Linux/Windows/macOS) covering Claude Code, Claude Desktop, Antigravity (auto),
// ChatGPT, Codex, Cursor, OpenCode, and Grok Build.
func TestDetectHarnessesDarwinMatrix(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(filepath.Join(home, "Applications"), 0o700); err != nil {
		t.Fatal(err)
	}

	writePlist := func(appName, version string) {
		t.Helper()
		p := filepath.Join(home, "Applications", appName, "Contents", "Info.plist")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		plist := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>` + version + `</string></dict></plist>`
		if err := os.WriteFile(p, []byte(plist), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writePlist("Antigravity.app", "1.4.2")
	writePlist("Claude.app", "0.9.1")
	writePlist("Cursor.app", "0.48.3")
	writePlist("ChatGPT.app", "1.2026.1")
	writePlist("Grok.app", "2.1.0")

	bins := map[string]string{
		"claude":   "/usr/local/bin/claude",
		"codex":    "/usr/local/bin/codex",
		"opencode": "/usr/local/bin/opencode",
	}
	versions := map[string]string{
		"/usr/local/bin/claude":   "1.0.42 (Claude Code)",
		"/usr/local/bin/codex":    "codex-cli 0.24.0",
		"/usr/local/bin/opencode": "opencode 0.5.7",
	}

	det := &HarnessDetector{
		GOOS:       "darwin",
		HomeDir:    home,
		A4SXDir:    filepath.Join(tmp, "a4sx"),
		IsElevated: func() bool { return false },
		// Isolate filesystem probes to the test's temp root so real macOS
		// /Applications/*.app bundles never leak into this test.
		Stat: func(p string) (os.FileInfo, error) {
			rel, err := filepath.Rel(tmp, p)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil, os.ErrNotExist
			}
			return os.Stat(p)
		},
		LookPath: func(name string) (string, error) {
			if p, ok := bins[name]; ok {
				return p, nil
			}
			return "", os.ErrNotExist
		},
		RunVersionFn: func(_ context.Context, bin string, _ ...string) (string, error) {
			if v, ok := versions[bin]; ok {
				return v, nil
			}
			return "", os.ErrNotExist
		},
	}

	got := det.Get(context.Background(), true)
	byID := map[string]HarnessInfo{}
	for _, h := range got {
		byID[h.ID] = h
	}

	wants := []struct {
		id       string
		version  string
		wakeMode string
	}{
		{id: "claude-code", version: "1.0.42", wakeMode: WakeModeAuto},
		{id: "claude-desktop", version: "0.9.1", wakeMode: WakeModePullOnly},
		{id: "antigravity", version: "1.4.2", wakeMode: WakeModePullOnly},
		{id: "chatgpt", version: "1.2026.1", wakeMode: WakeModePullOnly},
		{id: "codex", version: "0.24.0", wakeMode: WakeModePullOnly},
		{id: "cursor", version: "0.48.3", wakeMode: WakeModePullOnly},
		{id: "opencode", version: "0.5.7", wakeMode: WakeModePullOnly},
		{id: "grok", version: "2.1.0", wakeMode: WakeModePullOnly},
	}

	for _, w := range wants {
		h, ok := byID[w.id]
		if !ok {
			t.Errorf("missing darwin harness %q in %+v", w.id, got)
			continue
		}
		if !h.Installed {
			t.Errorf("darwin harness %q Installed=false, want true", w.id)
		}
		if h.Version != w.version {
			t.Errorf("darwin harness %q Version=%q, want %q", w.id, h.Version, w.version)
		}
		if h.WakeMode != w.wakeMode {
			t.Errorf("darwin harness %q WakeMode=%q, want %q", w.id, h.WakeMode, w.wakeMode)
		}
		if names := darwinHarnessProcessNames(w.id); len(names) == 0 {
			t.Errorf("darwinHarnessProcessNames(%q) empty", w.id)
		}
	}
}

func TestProbeCursorAgentDarwinHomebrewFallback(t *testing.T) {
	ctx := context.Background()
	fakeFileInfo := func(t *testing.T) os.FileInfo {
		t.Helper()
		p := filepath.Join(t.TempDir(), "cursor-agent")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fi
	}
	fi := fakeFileInfo(t)

	cases := []struct {
		name      string
		goos      string
		pathBin   string
		files     map[string]bool
		wantFound bool
		wantOrder string
	}{
		{
			name:      "darwin_path_checked_first",
			goos:      "darwin",
			pathBin:   "/custom/bin/cursor-agent",
			files:     map[string]bool{"/opt/homebrew/bin/cursor-agent": true},
			wantFound: true,
			wantOrder: "lookpath",
		},
		{
			name:      "darwin_arm64_homebrew_fallback",
			goos:      "darwin",
			files:     map[string]bool{"/opt/homebrew/bin/cursor-agent": true},
			wantFound: true,
		},
		{
			name:      "darwin_intel_homebrew_fallback",
			goos:      "darwin",
			files:     map[string]bool{"/usr/local/bin/cursor-agent": true},
			wantFound: true,
		},
		{
			name:      "darwin_absent_everywhere",
			goos:      "darwin",
			files:     map[string]bool{},
			wantFound: false,
		},
		{
			name:      "linux_does_not_probe_homebrew_paths",
			goos:      "linux",
			files:     map[string]bool{"/opt/homebrew/bin/cursor-agent": true},
			wantFound: false,
		},
		{
			name:      "linux_usr_local_bin_fallback",
			goos:      "linux",
			files:     map[string]bool{"/usr/local/bin/cursor-agent": true},
			wantFound: true,
		},
		{
			name:      "windows_does_not_probe_homebrew_paths",
			goos:      "windows",
			files:     map[string]bool{"/opt/homebrew/bin/cursor-agent": true, "/usr/local/bin/cursor-agent": true},
			wantFound: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var statCalls []string
			det := &HarnessDetector{
				GOOS:    tc.goos,
				HomeDir: t.TempDir(),
				LookPath: func(name string) (string, error) {
					if name == "cursor-agent" && tc.pathBin != "" {
						return tc.pathBin, nil
					}
					return "", os.ErrNotExist
				},
				Stat: func(p string) (os.FileInfo, error) {
					statCalls = append(statCalls, p)
					if tc.files[filepath.ToSlash(p)] {
						return fi, nil
					}
					return nil, os.ErrNotExist
				},
			}
			got := det.probeCursor(ctx)
			if got.AgentCLIFound != tc.wantFound {
				t.Fatalf("AgentCLIFound = %v, want %v (got %+v)", got.AgentCLIFound, tc.wantFound, got)
			}
			if tc.wantOrder == "lookpath" {
				for _, s := range statCalls {
					if filepath.ToSlash(s) == "/opt/homebrew/bin/cursor-agent" {
						t.Fatalf("LookPath hit must short-circuit Homebrew stat fallback, got statCalls=%v", statCalls)
					}
				}
			}
		})
	}
}
