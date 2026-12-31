package status

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestHarnessDetectorAllSixAndPluginStatus(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	localApp := filepath.Join(tmp, "localapp")
	roamingApp := filepath.Join(tmp, "roaming")
	a4sxDir := filepath.Join(tmp, "a4sx")

	// Antigravity: package.json version + plugin dir
	agyPkg := filepath.Join(localApp, "Programs", "Antigravity", "resources", "app", "package.json")
	if err := os.MkdirAll(filepath.Dir(agyPkg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agyPkg, []byte(`{"name":"antigravity","version":"1.24.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Claude Code: plugin dir under a4sxDir + binary via LookPath
	if err := os.MkdirAll(filepath.Join(a4sxDir, "claude-code-plugin", "a4sx-mesh"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Claude Desktop: app-0.9.3 dir + claude_desktop_config.json with a4sx MCP server (and dummy secret that must not leak)
	if err := os.MkdirAll(filepath.Join(localApp, "AnthropicClaude", "app-0.9.3"), 0o755); err != nil {
		t.Fatal(err)
	}
	cdCfg := filepath.Join(roamingApp, "Claude", "claude_desktop_config.json")
	if err := os.MkdirAll(filepath.Dir(cdCfg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cdCfg, []byte(`{"mcpServers":{"a4sx-mesh":{"command":"a4sx","env":{"TOKEN":"super_secret_should_never_surface"}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Cursor: package.json version, no plugin
	cursorPkg := filepath.Join(localApp, "Programs", "cursor", "resources", "app", "package.json")
	if err := os.MkdirAll(filepath.Dir(cursorPkg), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cursorPkg, []byte(`{"version":"0.48.2"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// OpenCode: binary via LookPath, no plugin
	// Codex: not installed

	det := &HarnessDetector{
		Timeout:    2 * time.Second,
		TTL:        60 * time.Second,
		GOOS:       "windows",
		HomeDir:    home,
		A4SXDir:    a4sxDir,
		IsElevated: func() bool { return false },
		Getenv: func(k string) string {
			switch k {
			case "LOCALAPPDATA":
				return localApp
			case "APPDATA":
				return roamingApp
			}
			return ""
		},
		LookPath: func(name string) (string, error) {
			switch name {
			case "claude":
				return `C:\bin\claude.exe`, nil
			case "opencode":
				return `C:\bin\opencode.exe`, nil
			default:
				return "", errors.New("not found")
			}
		},
		StorePackages: func() ([]string, error) { return nil, nil },
		RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
			switch bin {
			case `C:\bin\claude.exe`:
				return "2.1.45 (Claude Code)\n", nil
			case `C:\bin\opencode.exe`:
				return "opencode v0.3.12\n", nil
			}
			return "", errors.New("unexpected")
		},
	}

	got := det.Get(context.Background(), false)
	if len(got) != 8 {
		t.Fatalf("expected 8 harnesses, got %d: %+v", len(got), got)
	}

	want := []HarnessInfo{
		{ID: "antigravity", Name: "Antigravity", Installed: true, Version: "1.24.0", PluginInstalled: true, WakeMode: WakeModeAuto},
		{ID: "claude-code", Name: "Claude Code", Installed: true, Version: "2.1.45", PluginInstalled: true, WakeMode: WakeModeAuto},
		{ID: "claude-desktop", Name: "Claude Desktop", Installed: true, Version: "0.9.3", PluginInstalled: true, WakeMode: WakeModePullOnly},
		{ID: "chatgpt", Name: "ChatGPT", Installed: false, Version: "", PluginInstalled: false, WakeMode: WakeModePullOnly},
		{ID: "opencode", Name: "OpenCode", Installed: true, Version: "0.3.12", PluginInstalled: false, WakeMode: WakeModePullOnly},
		{ID: "codex", Name: "Codex", Installed: false, Version: "", PluginInstalled: false, WakeMode: WakeModePullOnly},
		{ID: "cursor", Name: "Cursor", Installed: true, Version: "0.48.2", PluginInstalled: false, WakeMode: WakeModePullOnly},
		{ID: "grok", Name: "Grok Build", Installed: false, Version: "", PluginInstalled: false, WakeMode: WakeModePullOnly},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("harness[%d] mismatch:\n got: %+v\nwant: %+v", i, got[i], want[i])
		}
	}
}

func TestHarnessDetectorCacheAndForceRefresh(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	var calls atomic.Int32

	det := &HarnessDetector{
		Timeout:    2 * time.Second,
		TTL:        60 * time.Second,
		GOOS:       "linux",
		HomeDir:    tmp,
		A4SXDir:    filepath.Join(tmp, "a4sx"),
		Now:        func() time.Time { return now },
		Getenv:     func(string) string { return "" },
		IsElevated: func() bool { return false },
		LookPath: func(name string) (string, error) {
			if name == "claude" {
				return "/usr/local/bin/claude", nil
			}
			return "", errors.New("not found")
		},
		RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
			calls.Add(1)
			return "1.0.0", nil
		},
	}

	_ = det.Get(context.Background(), false)
	if calls.Load() != 1 {
		t.Fatalf("expected 1 probe call, got %d", calls.Load())
	}

	// Within 60s TTL -> cached, no additional probe.
	now = now.Add(30 * time.Second)
	_ = det.Get(context.Background(), false)
	if calls.Load() != 1 {
		t.Fatalf("expected cached result within TTL, got %d calls", calls.Load())
	}

	// Force refresh bypasses TTL.
	_ = det.Get(context.Background(), true)
	if calls.Load() != 2 {
		t.Fatalf("expected force refresh to re-probe, got %d calls", calls.Load())
	}

	// After 60s TTL expires -> re-probes automatically.
	now = now.Add(61 * time.Second)
	_ = det.Get(context.Background(), false)
	if calls.Load() != 3 {
		t.Fatalf("expected expired TTL to re-probe, got %d calls", calls.Load())
	}
}

func TestHarnessDetectorParallelAndBoundedTimeout(t *testing.T) {
	tmp := t.TempDir()
	det := &HarnessDetector{
		Timeout:    120 * time.Millisecond,
		TTL:        60 * time.Second,
		GOOS:       "linux",
		HomeDir:    tmp,
		A4SXDir:    filepath.Join(tmp, "a4sx"),
		Getenv:     func(string) string { return "" },
		IsElevated: func() bool { return false },
		LookPath: func(name string) (string, error) {
			return "/usr/bin/" + name, nil
		},
		RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(60 * time.Millisecond):
				return "3.4.5", nil
			}
		},
	}

	start := time.Now()
	got := det.Get(context.Background(), true)
	elapsed := time.Since(start)
	if len(got) != 8 {
		t.Fatalf("expected 8 harnesses, got %d", len(got))
	}
	// If probes ran sequentially (5 CLI probes * 60ms = 300ms+), this would exceed 250ms.
	if elapsed > 250*time.Millisecond {
		t.Fatalf("expected parallel harness probes to complete quickly, took %v", elapsed)
	}
}

func TestReadSmallFileRejectsOversizedAndSymlink(t *testing.T) {
	tmp := t.TempDir()
	det := NewHarnessDetector()

	okFile := filepath.Join(tmp, "ok.json")
	if err := os.WriteFile(okFile, []byte(`{"version":"1.2.3"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, ok := det.readSmallFile(okFile, 64); !ok || string(b) != `{"version":"1.2.3"}` {
		t.Fatalf("expected small regular file to read cleanly, ok=%v b=%q", ok, string(b))
	}

	bigFile := filepath.Join(tmp, "big.json")
	if err := os.WriteFile(bigFile, make([]byte, 128), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := det.readSmallFile(bigFile, 64); ok {
		t.Fatalf("expected oversized file to be rejected")
	}

	// Directory must be rejected.
	if _, ok := det.readSmallFile(tmp, 64); ok {
		t.Fatalf("expected directory to be rejected")
	}

	// Symlink must be rejected (when OS allows symlink creation).
	sym := filepath.Join(tmp, "sym.json")
	if err := os.Symlink(okFile, sym); err == nil {
		if _, ok := det.readSmallFile(sym, 64); ok {
			t.Fatalf("expected symlink to be rejected by readSmallFile")
		}
	}
}

func TestHarnessDetectorSkipsVersionExecWhenElevated(t *testing.T) {
	tmp := t.TempDir()
	var execCalls atomic.Int32

	det := &HarnessDetector{
		Timeout:    2 * time.Second,
		TTL:        60 * time.Second,
		GOOS:       "linux",
		HomeDir:    tmp,
		A4SXDir:    filepath.Join(tmp, "a4sx"),
		Getenv:     func(string) string { return "" },
		IsElevated: func() bool { return true },
		LookPath: func(name string) (string, error) {
			if name == "claude" || name == "codex" {
				return "/usr/local/bin/" + name, nil
			}
			return "", errors.New("not found")
		},
		RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
			execCalls.Add(1)
			return "9.9.9", nil
		},
	}

	got := det.Get(context.Background(), true)
	if execCalls.Load() != 0 {
		t.Fatalf("elevated harness probe must never execute --version subprocesses, got %d calls", execCalls.Load())
	}
	foundClaude := false
	for _, h := range got {
		if h.ID == "claude-code" {
			foundClaude = true
			if !h.Installed || h.Version != "" {
				t.Fatalf("expected elevated claude-code Installed=true, Version=\"\", got %+v", h)
			}
		}
	}
	if !foundClaude {
		t.Fatalf("claude-code missing from harness list")
	}
}

func TestProbeChatGPTAndGrokFoundVsAbsentZeroExec(t *testing.T) {
	// Verify absent state across all OSes with zero exec calls.
	for _, goos := range []string{"windows", "darwin", "linux"} {
		t.Run("absent_"+goos, func(t *testing.T) {
			tmp := t.TempDir()
			var execCalls atomic.Int32
			det := &HarnessDetector{
				GOOS:          goos,
				HomeDir:       filepath.Join(tmp, "home"),
				A4SXDir:       filepath.Join(tmp, "a4sx"),
				Getenv:        func(string) string { return "" },
				IsElevated:    func() bool { return false },
				Stat:          func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
				LookPath:      func(string) (string, error) { return "", errors.New("not found") },
				StorePackages: func() ([]string, error) { return nil, nil },
				RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
					execCalls.Add(1)
					return "1.0.0", nil
				},
			}
			cg := det.probeChatGPT(context.Background())
			if cg.ID != "chatgpt" || cg.Installed || cg.PluginInstalled || cg.WakeMode != WakeModePullOnly {
				t.Fatalf("unexpected absent chatgpt: %+v", cg)
			}
			gr := det.probeGrok(context.Background())
			if gr.ID != "grok" || gr.Installed || gr.PluginInstalled || gr.WakeMode != WakeModePullOnly {
				t.Fatalf("unexpected absent grok: %+v", gr)
			}
			if execCalls.Load() != 0 {
				t.Fatalf("probeChatGPT/probeGrok must never exec subprocesses, got %d calls", execCalls.Load())
			}
		})
	}

	// Windows: ChatGPT Store package + MCP config, Grok via LookPath + GROK_HOME/config.toml (still zero exec).
	t.Run("found_windows_store_and_grok_path", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		localApp := filepath.Join(tmp, "localapp")
		roaming := filepath.Join(tmp, "roaming")
		grokHome := filepath.Join(tmp, "grok-home")
		cgCfg := filepath.Join(home, ".codex", "config.toml")
		if err := os.MkdirAll(filepath.Dir(cgCfg), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cgCfg, []byte("[mcp_servers.a4sx-mesh]\ncommand = 'C:\\a4sx\\a4sx.exe'\nargs = [\"mcp-plugin\", \"mcp\", \"--harness\", \"codex\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		grCfg := filepath.Join(grokHome, "config.toml")
		if err := os.MkdirAll(filepath.Dir(grCfg), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(grCfg, []byte("[mcp_servers.a4sx-mesh]\ncommand = 'C:\\a4sx\\a4sx.exe'\nargs = [\"mcp-plugin\", \"mcp\", \"--harness\", \"grok\"]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// A stale mcp.json next to it is ignored: Grok Build never reads it.
		if err := os.WriteFile(filepath.Join(grokHome, "mcp.json"), []byte(`{"mcpServers":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}

		var execCalls atomic.Int32
		det := &HarnessDetector{
			GOOS:       "windows",
			HomeDir:    home,
			A4SXDir:    filepath.Join(tmp, "a4sx"),
			IsElevated: func() bool { return false },
			Getenv: func(k string) string {
				switch k {
				case "LOCALAPPDATA":
					return localApp
				case "APPDATA":
					return roaming
				case "GROK_HOME":
					return grokHome
				}
				return ""
			},
			LookPath: func(name string) (string, error) {
				if name == "grok" {
					return `C:\bin\grok.exe`, nil
				}
				return "", errors.New("not found")
			},
			StorePackages: func() ([]string, error) {
				return []string{"OpenAI.ChatGPT-Desktop_1.2026.120.0_x64__2p2nqsd0c76g0"}, nil
			},
			RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
				execCalls.Add(1)
				return "9.9.9", nil
			},
		}

		cg := det.probeChatGPT(context.Background())
		if !cg.Installed || cg.Version != "1.2026.120.0" || !cg.PluginInstalled || cg.WakeMode != WakeModePullOnly {
			t.Fatalf("unexpected windows chatgpt: %+v", cg)
		}
		gr := det.probeGrok(context.Background())
		if !gr.Installed || !gr.PluginInstalled || gr.WakeMode != WakeModePullOnly {
			t.Fatalf("unexpected windows grok: %+v", gr)
		}
		if execCalls.Load() != 0 {
			t.Fatalf("expected zero exec calls for ChatGPT and Grok probes, got %d", execCalls.Load())
		}
	})

	// Cursor 3.36.4 ships resources/app/bin/grok-build.cmd launching Cursor.exe (nameDisplay="Grok Build").
	// Only Cursor installed must NOT report Grok Build as installed; both installed or standalone grok-build must.
	t.Run("cursor_grok_build_wrapper_not_confused_with_grok", func(t *testing.T) {
		tmp := t.TempDir()
		cursorRoot := filepath.Join(tmp, "apps", "cursor")
		binDir := filepath.Join(cursorRoot, "resources", "app", "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cursorRoot, "Cursor.exe"), []byte("MZ"), 0o600); err != nil {
			t.Fatal(err)
		}
		cursorCmd := filepath.Join(binDir, "cursor.cmd")
		grokWrapper := filepath.Join(binDir, "grok-build.cmd")
		wrapperBody := "@echo off\r\nset ELECTRON_RUN_AS_NODE=1\r\n\"%~dp0..\\..\\..\\Cursor.exe\" \"%~dp0..\\out\\cli.js\" %*\r\n"
		if err := os.WriteFile(cursorCmd, []byte(wrapperBody), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(grokWrapper, []byte(wrapperBody), 0o600); err != nil {
			t.Fatal(err)
		}

		mkDet := func(lp func(string) (string, error)) *HarnessDetector {
			return &HarnessDetector{
				GOOS:       "windows",
				HomeDir:    filepath.Join(tmp, "home"),
				A4SXDir:    filepath.Join(tmp, "a4sx"),
				Getenv:     func(string) string { return "" },
				IsElevated: func() bool { return false },
				LookPath:   lp,
				RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
					return "3.36.4", nil
				},
			}
		}

		// Case 1: Only Cursor installed (no standalone grok.exe).
		detOnlyCursor := mkDet(func(name string) (string, error) {
			switch name {
			case "cursor":
				return cursorCmd, nil
			case "grok-build":
				return grokWrapper, nil
			}
			return "", errors.New("not found")
		})
		if cr := detOnlyCursor.probeCursor(context.Background()); !cr.Installed {
			t.Fatalf("expected Cursor installed when only Cursor is present, got %+v", cr)
		}
		if gr := detOnlyCursor.probeGrok(context.Background()); gr.Installed {
			t.Fatalf("Cursor's grok-build.cmd must NOT report Grok Build as installed, got %+v", gr)
		}

		// Case 2: Both Cursor and standalone grok.exe installed.
		standaloneGrok := filepath.Join(tmp, "winget", "grok.exe")
		if err := os.MkdirAll(filepath.Dir(standaloneGrok), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(standaloneGrok, []byte("MZ"), 0o600); err != nil {
			t.Fatal(err)
		}
		detBoth := mkDet(func(name string) (string, error) {
			switch name {
			case "cursor":
				return cursorCmd, nil
			case "grok":
				return standaloneGrok, nil
			case "grok-build":
				return grokWrapper, nil
			}
			return "", errors.New("not found")
		})
		if cr := detBoth.probeCursor(context.Background()); !cr.Installed {
			t.Fatalf("expected Cursor installed when both are present, got %+v", cr)
		}
		if gr := detBoth.probeGrok(context.Background()); !gr.Installed {
			t.Fatalf("expected Grok Build installed when both are present, got %+v", gr)
		}

		// Case 3: Standalone non-Cursor grok-build binary on PATH.
		standaloneGB := filepath.Join(tmp, "bin", "grok-build.exe")
		if err := os.MkdirAll(filepath.Dir(standaloneGB), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(standaloneGB, []byte("MZ-standalone"), 0o600); err != nil {
			t.Fatal(err)
		}
		detStandalone := mkDet(func(name string) (string, error) {
			if name == "grok-build" {
				return standaloneGB, nil
			}
			return "", errors.New("not found")
		})
		if gr := detStandalone.probeGrok(context.Background()); !gr.Installed {
			t.Fatalf("expected standalone grok-build to report Grok Build installed, got %+v", gr)
		}

		// Case 4: Linux & macOS symlinked PATH entry (/usr/local/bin/grok-build -> Cursor's real
		// POSIX bin/grok-build shell script, no sibling cursor in /usr/local/bin/).
		// Real header text verbatim from Cursor 3.36.4 resources/app/bin/grok-build.
		realPOSIXWrapper := "#!/usr/bin/env sh\n" +
			"APP_NAME=\"cursor\"\n" +
			"QUALITY=\"stable\"\n" +
			"NAME=\"Cursor\"\n" +
			"SERVERDATAFOLDER=\".cursor-server\"\n" +
			"VSCODE_PATH=\"$(dirname \"$(dirname \"$(dirname \"$(dirname \"$(realpath \"$0\")\")\")\")\")\"\n"
		for _, goos := range []string{"linux", "darwin"} {
			t.Run("symlink_"+goos, func(t *testing.T) {
				linkPath := "/usr/local/bin/grok-build"
				targetDir := "/opt/cursor/resources/app/bin"
				if goos == "darwin" {
					targetDir = "/Applications/Cursor.app/Contents/Resources/app/bin"
				}
				targetPath := targetDir + "/grok-build"
				det := &HarnessDetector{
					GOOS:       goos,
					HomeDir:    filepath.Join(tmp, "home-"+goos),
					A4SXDir:    filepath.Join(tmp, "a4sx"),
					Getenv:     func(string) string { return "" },
					IsElevated: func() bool { return false },
					LookPath: func(name string) (string, error) {
						if name == "grok-build" {
							return linkPath, nil
						}
						return "", errors.New("not found")
					},
					EvalSymlinks: func(p string) (string, error) {
						if filepath.Clean(p) == filepath.Clean(linkPath) {
							return targetPath, nil
						}
						return p, nil
					},
					Stat: func(p string) (os.FileInfo, error) {
						// Simulate /usr/local/bin having NO sibling cursor, only resolved dir.
						return nil, os.ErrNotExist
					},
					ReadFile: func(p string) ([]byte, error) {
						if filepath.Clean(p) == filepath.Clean(targetPath) {
							return []byte(realPOSIXWrapper), nil
						}
						return nil, os.ErrNotExist
					},
				}
				if gr := det.probeGrok(context.Background()); gr.Installed {
					t.Fatalf("%s symlinked Cursor grok-build script must NOT report Grok Build installed, got %+v", goos, gr)
				}
			})
		}
	})

	// macOS: ~/Applications/ChatGPT.app Info.plist version + ~/Applications/Grok.app Info.plist version.
	t.Run("found_darwin_app_bundles", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		cgPlist := filepath.Join(home, "Applications", "ChatGPT.app", "Contents", "Info.plist")
		if err := os.MkdirAll(filepath.Dir(cgPlist), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cgPlist, []byte(`<plist><dict><key>CFBundleShortVersionString</key><string>1.2026.42</string></dict></plist>`), 0o600); err != nil {
			t.Fatal(err)
		}
		grPlist := filepath.Join(home, "Applications", "Grok.app", "Contents", "Info.plist")
		if err := os.MkdirAll(filepath.Dir(grPlist), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(grPlist, []byte(`<plist><dict><key>CFBundleShortVersionString</key><string>0.4.1</string></dict></plist>`), 0o600); err != nil {
			t.Fatal(err)
		}
		det := &HarnessDetector{
			GOOS:       "darwin",
			HomeDir:    home,
			A4SXDir:    filepath.Join(tmp, "a4sx"),
			Getenv:     func(string) string { return "" },
			IsElevated: func() bool { return false },
			LookPath:   func(string) (string, error) { return "", errors.New("not found") },
			RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
				t.Fatalf("unexpected exec %q", bin)
				return "", errors.New("unexpected")
			},
		}
		cg := det.probeChatGPT(context.Background())
		if !cg.Installed || cg.Version != "1.2026.42" || cg.WakeMode != WakeModePullOnly {
			t.Fatalf("unexpected darwin chatgpt: %+v", cg)
		}
		gr := det.probeGrok(context.Background())
		if !gr.Installed || gr.Version != "0.4.1" || gr.WakeMode != WakeModePullOnly {
			t.Fatalf("unexpected darwin grok: %+v", gr)
		}
	})

	// Linux: ~/.local/bin/chatgpt and ~/.grok/bin/grok (zero exec).
	t.Run("found_linux_local_bins", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		cgBin := filepath.Join(home, ".local", "bin", "chatgpt")
		grBin := filepath.Join(home, ".grok", "bin", "grok")
		for _, p := range []string{cgBin, grBin} {
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		det := &HarnessDetector{
			GOOS:       "linux",
			HomeDir:    home,
			A4SXDir:    filepath.Join(tmp, "a4sx"),
			Getenv:     func(string) string { return "" },
			IsElevated: func() bool { return false },
			LookPath:   func(string) (string, error) { return "", errors.New("not found") },
			RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
				t.Fatalf("unexpected exec %q", bin)
				return "", errors.New("unexpected")
			},
		}
		if cg := det.probeChatGPT(context.Background()); !cg.Installed || cg.WakeMode != WakeModePullOnly {
			t.Fatalf("unexpected linux chatgpt: %+v", cg)
		}
		if gr := det.probeGrok(context.Background()); !gr.Installed || gr.WakeMode != WakeModePullOnly {
			t.Fatalf("unexpected linux grok: %+v", gr)
		}
	})
}

func TestHarnessWakeModesAndClassificationAllSeven(t *testing.T) {
	wantWake := map[string]string{
		"claude-code": WakeModeAuto,
		"antigravity": WakeModeAuto,
		"chatgpt":     WakeModePullOnly,
		"codex":       WakeModePullOnly,
		"opencode":    WakeModePullOnly,
		"cursor":      WakeModePullOnly,
		"grok":        WakeModePullOnly,
	}

	tmp := t.TempDir()
	det := &HarnessDetector{
		GOOS:          "linux",
		HomeDir:       filepath.Join(tmp, "home"),
		A4SXDir:       filepath.Join(tmp, "a4sx"),
		Getenv:        func(string) string { return "" },
		IsElevated:    func() bool { return false },
		Stat:          func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		StorePackages: func() ([]string, error) { return nil, nil },
	}
	byID := map[string]HarnessInfo{}
	for _, h := range det.Get(context.Background(), true) {
		byID[h.ID] = h
	}
	for id, want := range wantWake {
		h, ok := byID[id]
		if !ok {
			t.Fatalf("missing harness %q from HarnessDetector.Get", id)
		}
		if h.WakeMode != want {
			t.Errorf("harness %q WakeMode = %q, want %q", id, h.WakeMode, want)
		}
		if got := HarnessWakeModeForOS(id, "linux"); got != want {
			t.Errorf("HarnessWakeModeForOS(%q, linux) = %q, want %q", id, got, want)
		}
	}

	// proxy_status.go classification across all 7 harnesses + false-match guards.
	classifyCases := []struct {
		name       string
		harness    string
		entrypoint string
		agyAttach  bool
		cmdline    string
		cellName   string
		want       string
		wantWake   string
	}{
		{"claude_explicit", "claude-code", "", false, "", "cell1", "claude-code", WakeModeAuto},
		{"antigravity_explicit", "antigravity", "", false, "", "cell2", "agy-attach", HarnessWakeMode("antigravity")},
		{"chatgpt_explicit", "chatgpt", "", false, "", "cell3", "chatgpt", WakeModePullOnly},
		{"chatgpt_desktop", "chatgpt-desktop", "", false, "", "cell3b", "chatgpt", WakeModePullOnly},
		{"chatgpt_cmdline", "", "", false, "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT", "box", "chatgpt", WakeModePullOnly},
		{"chatgpt_cell_name", "", "", false, "", "wk8-chatgpt", "chatgpt", WakeModePullOnly},
		{"codex_desktop", "codex-desktop", "", false, "", "cell4", "codex", WakeModePullOnly},
		{"opencode_explicit", "opencode", "", false, "", "cell5", "opencode", WakeModePullOnly},
		{"cursor_explicit", "cursor", "", false, "", "cell6", "cursor", WakeModePullOnly},
		{"grok_explicit", "grok", "", false, "", "cell7", "grok", WakeModePullOnly},
		{"grok_build", "grok-build", "", false, "", "cell7b", "grok", WakeModePullOnly},
		{"grok_cmdline", "", "", false, "/usr/local/bin/grok agent --leader stdio", "box", "grok", WakeModePullOnly},
		{"grok_cell_name", "", "", false, "", "wk8-grok", "grok", WakeModePullOnly},
		{"ngrok_no_false_match", "", "", false, "/usr/local/bin/ngrok http 8080", "ngrok-cell", "", ""},
		{"grokking_no_false_match", "", "", false, "/usr/bin/grokking-tool", "grokking-cell", "", ""},
	}
	for _, tc := range classifyCases {
		t.Run(tc.name, func(t *testing.T) {
			got := DetectHarnessFull(tc.harness, tc.entrypoint, tc.agyAttach, tc.cmdline, tc.cellName)
			if got != tc.want {
				t.Errorf("DetectHarnessFull = %q, want %q", got, tc.want)
			}
			if gotWake := HarnessWakeMode(got); gotWake != tc.wantWake {
				t.Errorf("HarnessWakeMode(%q) = %q, want %q", got, gotWake, tc.wantWake)
			}
		})
	}
}

func TestSnapshotHonestRebootRecoveryAndWakeModeAllSeven(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	if err := os.MkdirAll(a4sxDir, 0o700); err != nil {
		t.Fatal(err)
	}

	origJSON := snapshotJSONFn
	origH := snapshotHarnessesFn
	origWD := snapshotWatchdogFn
	t.Cleanup(func() {
		snapshotJSONFn = origJSON
		snapshotHarnessesFn = origH
		snapshotWatchdogFn = origWD
	})

	snapshotJSONFn = func(a Amdx, timeout time.Duration, args ...string) (any, error) {
		if len(args) >= 2 && args[0] == "mesh" && args[1] == "cells" {
			return map[string]any{
				"cells": []any{
					map[string]any{"name": "c-claude", "harness": "claude-code", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "c-agy", "harness": "antigravity", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "c-chatgpt", "harness": "chatgpt", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "c-codex", "harness": "codex", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "c-opencode", "harness": "opencode", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "c-cursor", "harness": "cursor", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "c-grok", "harness": "grok-build", "local": map[string]any{"state": "running"}},
					map[string]any{"name": "c-chatgpt-stopped", "harness": "chatgpt", "local": map[string]any{"state": RebootRecoveryStoppedByUser}},
				},
			}, nil
		}
		return map[string]any{}, nil
	}
	snapshotHarnessesFn = func(ctx context.Context) []HarnessInfo { return nil }
	snapshotWatchdogFn = func(ctx context.Context) WatchdogStatus {
		return WatchdogStatus{Enabled: true, Supported: true}
	}

	snap := TakeInDir(Amdx{Bin: "fake"}, a4sxDir, filepath.Join(tmp, "sessions"), nil)

	cases := []struct {
		cell       string
		wantWake   string
		wantReboot string
	}{
		{"c-claude", WakeModeAuto, RebootRecoveryYes},
		{"c-agy", HarnessWakeMode("antigravity"), func() string {
			if HarnessWakeMode("antigravity") == WakeModeAuto {
				return RebootRecoveryYes
			}
			return RebootRecoveryManual
		}()},
		{"c-chatgpt", WakeModePullOnly, RebootRecoveryManual},
		{"c-codex", WakeModePullOnly, RebootRecoveryManual},
		{"c-opencode", WakeModePullOnly, RebootRecoveryManual},
		{"c-cursor", WakeModePullOnly, RebootRecoveryManual},
		{"c-grok", WakeModePullOnly, RebootRecoveryManual},
		{"c-chatgpt-stopped", WakeModePullOnly, RebootRecoveryStoppedByUser},
	}
	for _, tc := range cases {
		if got := snap.Flows[tc.cell].WakeMode; got != tc.wantWake {
			t.Errorf("%s WakeMode = %q, want %q", tc.cell, got, tc.wantWake)
		}
		if got := snap.RebootRecovery[tc.cell]; got != tc.wantReboot {
			t.Errorf("%s RebootRecovery = %q, want %q", tc.cell, got, tc.wantReboot)
		}
	}
}

func TestOpenCodeV2ServersPluginDetection(t *testing.T) {
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	v2Cfg := `{"mcp":{"servers":{"a4sx-mesh":{"type":"local","command":["a4sx.exe","mcp-plugin","mcp","--harness","opencode"]}}}}`
	if err := os.WriteFile(filepath.Join(cfgDir, "opencode.json"), []byte(v2Cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	det := &HarnessDetector{
		GOOS:          "windows",
		HomeDir:       home,
		Getenv:        func(string) string { return "" },
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		StorePackages: func() ([]string, error) { return nil, nil },
	}
	info := det.probeOpenCode(context.Background())
	if !info.PluginInstalled {
		t.Fatalf("expected OpenCode v2 mcp.servers.a4sx-mesh to set PluginInstalled=true, got %+v", info)
	}
}

func TestOpenCodeConfigEnvOverrideDetection(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	xdg := filepath.Join(tmp, "xdg")
	customCfg := filepath.Join(tmp, "isolated", "custom-opencode.json")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(xdg, "opencode"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(customCfg), 0o700); err != nil {
		t.Fatal(err)
	}

	makeDet := func(env map[string]string) *HarnessDetector {
		return &HarnessDetector{
			GOOS:          "windows",
			HomeDir:       home,
			Getenv:        func(k string) string { return env[k] },
			LookPath:      func(string) (string, error) { return "", errors.New("not found") },
			StorePackages: func() ([]string, error) { return nil, nil },
		}
	}

	// 1. OPENCODE_CONFIG outside home has a4sx-mesh; XDG does not -> detected.
	v1Cfg := `{"mcp":{"a4sx-mesh":{"type":"local","command":["a4sx.exe","mcp-plugin","mcp","--harness","opencode"],"enabled":true}}}`
	if err := os.WriteFile(customCfg, []byte(v1Cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	det := makeDet(map[string]string{"OPENCODE_CONFIG": customCfg, "XDG_CONFIG_HOME": xdg})
	if info := det.probeOpenCode(context.Background()); !info.PluginInstalled {
		t.Fatalf("expected OPENCODE_CONFIG entry outside home to set PluginInstalled=true, got %+v", info)
	}

	// 2. OPENCODE_CONFIG points to a missing file while XDG has a4sx-mesh -> NOT detected.
	missingCfg := filepath.Join(tmp, "isolated", "missing.json")
	if err := os.WriteFile(filepath.Join(xdg, "opencode", "opencode.json"), []byte(v1Cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	detMissing := makeDet(map[string]string{"OPENCODE_CONFIG": missingCfg, "XDG_CONFIG_HOME": xdg})
	if info := detMissing.probeOpenCode(context.Background()); info.PluginInstalled {
		t.Fatalf("expected missing OPENCODE_CONFIG to override XDG (PluginInstalled=false), got %+v", info)
	}

	// 3. Relative OPENCODE_CONFIG is refused -> NOT detected.
	detRel := makeDet(map[string]string{"OPENCODE_CONFIG": filepath.Join("rel", "opencode.json"), "XDG_CONFIG_HOME": xdg})
	if info := detRel.probeOpenCode(context.Background()); info.PluginInstalled {
		t.Fatalf("expected relative OPENCODE_CONFIG to be refused (PluginInstalled=false), got %+v", info)
	}

	// 4. Symlink OPENCODE_CONFIG is refused -> NOT detected.
	symPath := filepath.Join(tmp, "isolated", "sym-opencode.json")
	if err := os.Symlink(customCfg, symPath); err == nil {
		detSym := makeDet(map[string]string{"OPENCODE_CONFIG": symPath, "XDG_CONFIG_HOME": xdg})
		if info := detSym.probeOpenCode(context.Background()); info.PluginInstalled {
			t.Fatalf("expected symlink OPENCODE_CONFIG to be refused (PluginInstalled=false), got %+v", info)
		}
	}
}

func TestWindowsVMProgramDiscoveryFixes(t *testing.T) {
	t.Run("probeGrok_finds_winget_links_without_path_zero_exec", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		localApp := filepath.Join(tmp, "LocalApp")
		wingetGrok := filepath.Join(localApp, "Microsoft", "WinGet", "Links", "grok.exe")
		if err := os.MkdirAll(filepath.Dir(wingetGrok), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(wingetGrok, []byte("MZ"), 0o600); err != nil {
			t.Fatal(err)
		}
		var execCalls atomic.Int32
		det := &HarnessDetector{
			GOOS:    "windows",
			HomeDir: home,
			A4SXDir: filepath.Join(tmp, "a4sx"),
			Getenv: func(k string) string {
				if k == "LOCALAPPDATA" {
					return localApp
				}
				return ""
			},
			IsElevated: func() bool { return false },
			LookPath:   func(string) (string, error) { return "", errors.New("not on PATH") },
			RunVersionFn: func(context.Context, string, ...string) (string, error) {
				execCalls.Add(1)
				return "1.0.104", nil
			},
		}
		got := det.probeGrok(context.Background())
		if !got.Installed || got.WakeMode != WakeModePullOnly {
			t.Fatalf("expected WinGet grok.exe to be detected, got %+v", got)
		}
		if execCalls.Load() != 0 {
			t.Fatalf("probeGrok must stay zero-exec, got %d calls", execCalls.Load())
		}
	})

	t.Run("probeCursor_reads_package_json_from_custom_path_with_spaces_zero_exec", func(t *testing.T) {
		tmp := t.TempDir()
		cursorApp := filepath.Join(tmp, "my apps", "cursor", "resources", "app")
		cursorCmd := filepath.Join(cursorApp, "bin", "cursor.cmd")
		if err := os.MkdirAll(filepath.Dir(cursorCmd), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cursorCmd, []byte("@echo off\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cursorApp, "package.json"), []byte(`{"name":"Cursor","version":"3.36.4"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		var execCalls atomic.Int32
		det := &HarnessDetector{
			GOOS:    "windows",
			HomeDir: filepath.Join(tmp, "home"),
			A4SXDir: filepath.Join(tmp, "a4sx"),
			Getenv: func(k string) string {
				if k == "LOCALAPPDATA" {
					return filepath.Join(tmp, "LocalApp")
				}
				return ""
			},
			IsElevated: func() bool { return true }, // must still resolve version without exec
			LookPath: func(name string) (string, error) {
				if name == "cursor" {
					return cursorCmd, nil
				}
				return "", errors.New("not found")
			},
			RunVersionFn: func(context.Context, string, ...string) (string, error) {
				execCalls.Add(1)
				return "9.9.9", nil
			},
		}
		got := det.probeCursor(context.Background())
		if !got.Installed || got.Version != "3.36.4" {
			t.Fatalf("expected Cursor 3.36.4 from custom package.json, got %+v", got)
		}
		if execCalls.Load() != 0 {
			t.Fatalf("expected zero exec calls when package.json is present next to cursor.cmd, got %d", execCalls.Load())
		}
	})

	t.Run("probeCursor_falls_back_to_runVersion_without_package_json", func(t *testing.T) {
		tmp := t.TempDir()
		cursorCmd := filepath.Join(tmp, "apps", "cursor", "resources", "app", "bin", "cursor.cmd")
		if err := os.MkdirAll(filepath.Dir(cursorCmd), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cursorCmd, []byte("@echo off\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		det := &HarnessDetector{
			GOOS:    "windows",
			HomeDir: filepath.Join(tmp, "home"),
			A4SXDir: filepath.Join(tmp, "a4sx"),
			Getenv: func(k string) string {
				if k == "LOCALAPPDATA" {
					return filepath.Join(tmp, "LocalApp")
				}
				return ""
			},
			IsElevated: func() bool { return false },
			LookPath: func(name string) (string, error) {
				if name == "cursor" {
					return cursorCmd, nil
				}
				return "", errors.New("not found")
			},
			RunVersionFn: func(context.Context, string, ...string) (string, error) {
				return "3.36.4\n5bc9968f8fd296fb222e9752a5194c9ae05aa760\nx64\n", nil
			},
		}
		got := det.probeCursor(context.Background())
		if !got.Installed || got.Version != "3.36.4" {
			t.Fatalf("expected Cursor 3.36.4 from runVersion fallback, got %+v", got)
		}
	})

	t.Run("cursor_grok_build_cmd_matches_real_vm_wrapper", func(t *testing.T) {
		tmp := t.TempDir()
		binDir := filepath.Join(tmp, "apps", "cursor", "resources", "app", "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		wrapper := filepath.Join(binDir, "grok-build.cmd")
		body := "@echo off\r\nsetlocal\r\nset VSCODE_DEV=\r\nset ELECTRON_RUN_AS_NODE=1\r\n\"%~dp0..\\..\\..\\Cursor.exe\" \"%~dp0..\\out\\cli.js\" %*\r\nIF %ERRORLEVEL% NEQ 0 EXIT /b %ERRORLEVEL%\r\nendlocal\r\n"
		if err := os.WriteFile(wrapper, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		det := &HarnessDetector{GOOS: "windows", HomeDir: filepath.Join(tmp, "home")}
		if !det.isCursorGrokBuildWrapper(wrapper) {
			t.Fatalf("expected real VM Cursor grok-build.cmd content to be detected as Cursor wrapper")
		}
	})
}

func TestProbeAntigravityWindowsPEVersion(t *testing.T) {
	t.Run("uses_pe_file_version_without_package_json_zero_exec_elevated", func(t *testing.T) {
		tmp := t.TempDir()
		localApp := filepath.Join(tmp, "LocalApp")
		exe := filepath.Join(localApp, "Programs", "Antigravity", "Antigravity.exe")
		if err := os.MkdirAll(filepath.Dir(exe), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exe, []byte("MZ"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Electron's top-level "version" file (e.g. 44.9.1) must NOT be mistaken for Antigravity's version.
		if err := os.WriteFile(filepath.Join(filepath.Dir(exe), "version"), []byte("44.9.1"), 0o600); err != nil {
			t.Fatal(err)
		}
		var execCalls atomic.Int32
		var pePath string
		det := &HarnessDetector{
			GOOS:    "windows",
			HomeDir: filepath.Join(tmp, "home"),
			A4SXDir: filepath.Join(tmp, "a4sx"),
			Getenv: func(k string) string {
				if k == "LOCALAPPDATA" {
					return localApp
				}
				return ""
			},
			IsElevated: func() bool { return true },
			LookPath:   func(string) (string, error) { return "", errors.New("not found") },
			ReadPEFileVersion: func(p string) string {
				pePath = p
				return "2.43.1"
			},
			RunVersionFn: func(context.Context, string, ...string) (string, error) {
				execCalls.Add(1)
				return "9.9.9", nil
			},
		}
		got := det.probeAntigravity(context.Background())
		if !got.Installed || got.Version != "2.43.1" || got.WakeMode != WakeModeAuto {
			t.Fatalf("expected Antigravity 2.43.1 from PE FileVersion, got %+v", got)
		}
		if pePath != exe {
			t.Fatalf("expected PE read on %q, got %q", exe, pePath)
		}
		if execCalls.Load() != 0 {
			t.Fatalf("expected zero exec calls, got %d", execCalls.Load())
		}
	})

	t.Run("package_json_takes_precedence_over_pe", func(t *testing.T) {
		tmp := t.TempDir()
		localApp := filepath.Join(tmp, "LocalApp")
		appDir := filepath.Join(localApp, "Programs", "Antigravity")
		pkg := filepath.Join(appDir, "resources", "app", "package.json")
		if err := os.MkdirAll(filepath.Dir(pkg), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pkg, []byte(`{"version":"1.24.0"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(appDir, "Antigravity.exe"), []byte("MZ"), 0o600); err != nil {
			t.Fatal(err)
		}
		var peCalls atomic.Int32
		det := &HarnessDetector{
			GOOS:    "windows",
			HomeDir: filepath.Join(tmp, "home"),
			A4SXDir: filepath.Join(tmp, "a4sx"),
			Getenv: func(k string) string {
				if k == "LOCALAPPDATA" {
					return localApp
				}
				return ""
			},
			IsElevated: func() bool { return false },
			LookPath:   func(string) (string, error) { return "", errors.New("not found") },
			ReadPEFileVersion: func(string) string {
				peCalls.Add(1)
				return "2.43.1"
			},
		}
		got := det.probeAntigravity(context.Background())
		if !got.Installed || got.Version != "1.24.0" {
			t.Fatalf("expected package.json version 1.24.0, got %+v", got)
		}
		if peCalls.Load() != 0 {
			t.Fatalf("expected PE reader not to be called when package.json provides version, got %d", peCalls.Load())
		}
	})

	t.Run("falls_back_to_runVersion_when_pe_empty", func(t *testing.T) {
		tmp := t.TempDir()
		localApp := filepath.Join(tmp, "LocalApp")
		appDir := filepath.Join(localApp, "Programs", "Antigravity")
		cmd := filepath.Join(appDir, "bin", "antigravity.cmd")
		if err := os.MkdirAll(filepath.Dir(cmd), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(appDir, "Antigravity.exe"), []byte("MZ"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cmd, []byte("@echo off\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		det := &HarnessDetector{
			GOOS:    "windows",
			HomeDir: filepath.Join(tmp, "home"),
			A4SXDir: filepath.Join(tmp, "a4sx"),
			Getenv: func(k string) string {
				if k == "LOCALAPPDATA" {
					return localApp
				}
				return ""
			},
			IsElevated:        func() bool { return false },
			LookPath:          func(string) (string, error) { return "", errors.New("not found") },
			ReadPEFileVersion: func(string) string { return "" },
			RunVersionFn: func(_ context.Context, bin string, _ ...string) (string, error) {
				if bin == cmd {
					return "2.44.0\n", nil
				}
				return "", errors.New("unexpected bin")
			},
		}
		got := det.probeAntigravity(context.Background())
		if !got.Installed || got.Version != "2.44.0" {
			t.Fatalf("expected runVersion fallback 2.44.0, got %+v", got)
		}
	})

	t.Run("real_windows_pe_reader", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("Windows-only PE version resource check")
		}
		tmp := t.TempDir()
		notPE := filepath.Join(tmp, "not-a-pe.txt")
		if err := os.WriteFile(notPE, []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"", tmp, filepath.Join(tmp, "missing.exe"), notPE} {
			if v := readPEFileVersion(bad); v != "" {
				t.Errorf("readPEFileVersion(%q) = %q, want empty", bad, v)
			}
		}
		if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
			k32 := filepath.Join(sysRoot, "System32", "kernel32.dll")
			if _, err := os.Stat(k32); err == nil {
				if v := readPEFileVersion(k32); v == "" {
					t.Errorf("expected non-empty PE FileVersion for %s", k32)
				}
				sym := filepath.Join(tmp, "kernel32-link.dll")
				if err := os.Symlink(k32, sym); err == nil {
					if v := readPEFileVersion(sym); v != "" {
						t.Errorf("expected symlink %s to be rejected, got %q", sym, v)
					}
				}
			}
		}
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			agyExe := filepath.Join(local, "Programs", "antigravity", "Antigravity.exe")
			if _, err := os.Stat(agyExe); err == nil {
				det := &HarnessDetector{
					GOOS:       "windows",
					IsElevated: func() bool { return true }, // zero-exec proof
					LookPath:   func(string) (string, error) { return "", errors.New("not on PATH") },
				}
				got := det.probeAntigravity(context.Background())
				if !got.Installed || got.Version == "" || !harnessSemverRx.MatchString(got.Version) {
					t.Fatalf("expected live Antigravity PE semver version with zero exec, got %+v", got)
				}
				if got.Version == "44.9.1" {
					t.Fatalf("got Electron version 44.9.1 instead of Antigravity PE FileVersion")
				}
			}
		}
	})
}

func TestProbeWindowsOfficialInstallPathsAndEmptyEnvGuards(t *testing.T) {
	t.Run("winget_links_detected_without_path", func(t *testing.T) {
		cases := []struct {
			name  string
			exe   string
			ver   string
			probe func(*HarnessDetector, context.Context) HarnessInfo
		}{
			{"claude-code", "claude.exe", "2.1.358 (Claude Code)", (*HarnessDetector).probeClaudeCode},
			{"opencode", "opencode.exe", "opencode v2.6.4", (*HarnessDetector).probeOpenCode},
			{"codex", "codex.exe", "codex-cli 0.180.0", (*HarnessDetector).probeCodex},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				localApp := filepath.Join(tmp, "LocalApp")
				link := filepath.Join(localApp, "Microsoft", "WinGet", "Links", tc.exe)
				if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(link, []byte("MZ"), 0o600); err != nil {
					t.Fatal(err)
				}
				det := &HarnessDetector{
					GOOS:    "windows",
					HomeDir: filepath.Join(tmp, "home"),
					A4SXDir: filepath.Join(tmp, "a4sx"),
					Getenv: func(k string) string {
						if k == "LOCALAPPDATA" {
							return localApp
						}
						return ""
					},
					IsElevated:    func() bool { return false },
					LookPath:      func(string) (string, error) { return "", errors.New("not on PATH") },
					StorePackages: func() ([]string, error) { return nil, nil },
					RunVersionFn: func(_ context.Context, bin string, _ ...string) (string, error) {
						if bin != link {
							return "", errors.New("unexpected bin: " + bin)
						}
						return tc.ver, nil
					},
				}
				got := tc.probe(det, context.Background())
				if !got.Installed || got.Version == "" {
					t.Fatalf("expected %s WinGet link to be detected, got %+v", tc.name, got)
				}
			})
		}
	})

	t.Run("empty_env_never_stats_relative_paths", func(t *testing.T) {
		t.Setenv("USERPROFILE", "")
		t.Setenv("HOME", "")
		t.Setenv("LOCALAPPDATA", "")
		t.Setenv("APPDATA", "")
		var relPaths []string
		det := &HarnessDetector{
			GOOS:       "windows",
			Getenv:     func(string) string { return "" },
			IsElevated: func() bool { return true },
			LookPath:   func(string) (string, error) { return "", errors.New("not found") },
			Stat: func(p string) (os.FileInfo, error) {
				if !filepath.IsAbs(p) {
					relPaths = append(relPaths, p)
				}
				return nil, os.ErrNotExist
			},
			StorePackages: func() ([]string, error) { return nil, nil },
		}
		_ = det.probeAntigravity(context.Background())
		_ = det.probeClaudeCode(context.Background())
		_ = det.probeOpenCode(context.Background())
		_ = det.probeCodex(context.Background())
		_ = det.probeGrok(context.Background())
		if len(relPaths) > 0 {
			t.Fatalf("probes must not stat relative paths when env vars are empty, got: %v", relPaths)
		}
	})
}

func TestProbeCursorLinuxUsrLocalBinAgent(t *testing.T) {
	det := &HarnessDetector{
		GOOS:     "linux",
		Getenv:   func(string) string { return "" },
		LookPath: func(string) (string, error) { return "", errors.New("not found") },
		Stat: func(path string) (os.FileInfo, error) {
			if path == "/usr/local/bin/cursor-agent" {
				return os.Stat(os.Args[0])
			}
			return nil, os.ErrNotExist
		},
		ReadFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
		ReadDir:  func(string) ([]os.DirEntry, error) { return nil, os.ErrNotExist },
	}
	info := det.probeCursor(context.Background())
	if !info.AgentCLIFound {
		t.Fatalf("expected Linux probeCursor to detect /usr/local/bin/cursor-agent, got %+v", info)
	}
}
