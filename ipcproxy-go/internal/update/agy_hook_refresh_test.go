package update

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func TestUpdateRefreshesAgyGuardHookToCurrentSymlinkAcrossTwoUpdates(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("current symlink layout self-update is Unix-only; Windows does not use current symlink layout")
	}

	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)

	base := t.TempDir()
	appDir := filepath.Join(base, "app")
	if err := pf.SecureDir(appDir, base); err != nil {
		t.Fatalf("pf.SecureDir: %v", err)
	}
	dir102 := filepath.Join(appDir, "1.0.2-aaaa1111")
	if err := os.MkdirAll(dir102, 0o700); err != nil {
		t.Fatal(err)
	}
	exe102 := filepath.Join(dir102, "a4sx")
	if err := os.WriteFile(exe102, []byte("#!/bin/sh\necho 1.0.2 impl:go\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	curLink := filepath.Join(appDir, "current")
	if err := os.Symlink("1.0.2-aaaa1111", curLink); err != nil {
		t.Fatal(err)
	}

	// Pre-populate Antigravity hooks.json with an old ephemeral 1.0.2 versioned path + foreign hook.
	home := filepath.Join(t.TempDir(), "home")
	pluginDir := filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh")
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreignSnippet := `{   "PreToolUse": [ {"matcher":"*","hooks":[{"type":"command","command":"echo keep-me"}]} ] }`
	hooksPath := filepath.Join(pluginDir, "hooks.json")
	initialHooks := "{\n" +
		"  \"a4sx-mesh-guard\": {\n" +
		"    \"PreToolUse\": [{\"matcher\": \"*\", \"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + exe102 + "\\\" agy-plugin hook pre-tool-guard\", \"timeout\": 10}]}],\n" +
		"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + exe102 + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}],\n" +
		"    \"SessionEnd\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + exe102 + "\\\" agy-plugin hook session-end\", \"timeout\": 5}]}]\n" +
		"  },\n" +
		"  \"a4sx-mesh-guard-2\": " + foreignSnippet + "\n" +
		"}\n"
	if err := os.WriteFile(hooksPath, []byte(initialHooks), 0o600); err != nil {
		t.Fatal(err)
	}
	otherMCPSrv := `{ "command": "/bin/other", "args": [] }`
	mcpPath := filepath.Join(pluginDir, "mcp_config.json")
	initialMCP := "{\n  \"mcpServers\": {\n    \"a4sx-mesh\": {\n      \"command\": \"" + exe102 + "\",\n      \"args\": [\"agy-plugin\", \"mcp\"],\n      \"env\": {}\n    },\n    \"other-srv\": " + otherMCPSrv + "\n  }\n}\n"
	if err := os.WriteFile(mcpPath, []byte(initialMCP), 0o600); err != nil {
		t.Fatal(err)
	}

	runOneUpdate := func(curVer, nextVer string) {
		t.Helper()
		payload := []byte("#!/bin/sh\necho " + nextVer + " impl:go\n")
		archiveBytes := buildValidReleaseTarGz(t, nextVer, payload)
		srv, _ := f.makeReleaseServer(t, nextVer, archiveBytes, archiveBytes)

		res, err := Run(context.Background(), Options{
			BaseURL:        srv.URL,
			ExePath:        filepath.Join(curLink, "a4sx"),
			CurrentVersion: curVer,
			TargetVersion:  nextVer,
			GOOS:           "linux",
			GOARCH:         "amd64",
			TrustKeys:      []release.TrustKey{f.trustKey},
			HTTPClient:     srv.Client(),
			SelfCheck: func(ctx context.Context, path string) error {
				return DefaultSelfCheckVersion(ctx, path, nextVer)
			},
			AgyHomeDir: home,
		})
		if err != nil {
			t.Fatalf("Run(%s -> %s): %v", curVer, nextVer, err)
		}
		if res.ExePath != filepath.Join(curLink, "a4sx") {
			t.Fatalf("res.ExePath = %q, want %q", res.ExePath, filepath.Join(curLink, "a4sx"))
		}
	}

	// Update 1: 1.0.2 -> 1.0.3 (rewrites old ephemeral 1.0.2 path to <app>/current/a4sx)
	runOneUpdate("1.0.2", "1.0.3")

	got1, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	wantCurExe := filepath.Join(curLink, "a4sx")
	var doc1 map[string]any
	if err := json.Unmarshal(got1, &doc1); err != nil {
		t.Fatalf("parse hooks.json after update 1: %v", err)
	}
	group1, _ := doc1["a4sx-mesh-guard"].(map[string]any)
	if _, hasPre := group1["PreToolUse"]; hasPre {
		t.Fatalf("update 1 did not strip legacy PreToolUse from hooks.json:\n%s", got1)
	}
	if _, hasEnd := group1["SessionEnd"]; hasEnd {
		t.Fatalf("update 1 did not strip legacy SessionEnd from hooks.json:\n%s", got1)
	}
	ss1, _ := group1["SessionStart"].([]any)
	h1, _ := ss1[0].(map[string]any)
	if _, hasWrapper := h1["hooks"]; hasWrapper {
		t.Fatalf("update 1 SessionStart must be flat:\n%s", got1)
	}
	cmd1, _ := h1["command"].(string)
	if cmd1 != `"`+wantCurExe+`" agy-plugin hook session-start` {
		t.Fatalf("update 1 command = %q, want %q", cmd1, `"`+wantCurExe+`" agy-plugin hook session-start`)
	}
	pi1, _ := group1["PreInvocation"].([]any)
	if len(pi1) != 1 {
		t.Fatalf("update 1 did not add PreInvocation:\n%s", got1)
	}
	pih1, _ := pi1[0].(map[string]any)
	if pih1["command"] != `"`+wantCurExe+`" agy-plugin hook pre-invocation` {
		t.Fatalf("update 1 PreInvocation command = %q", pih1["command"])
	}
	if strings.Contains(string(got1), "1.0.2-aaaa1111") {
		t.Fatalf("update 1 left stale 1.0.2 path in hooks.json:\n%s", got1)
	}
	if !strings.Contains(string(got1), `"a4sx-mesh-guard-2": `+foreignSnippet) {
		t.Fatalf("update 1 altered foreign hook:\n%s", got1)
	}
	gotMCP1, err := os.ReadFile(mcpPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotMCP1), `"`+wantCurExe+`"`) || strings.Contains(string(gotMCP1), "1.0.2-aaaa1111") {
		t.Fatalf("update 1 did not refresh mcp_config.json to %q:\n%s", wantCurExe, gotMCP1)
	}
	if !strings.Contains(string(gotMCP1), `"other-srv": `+otherMCPSrv) {
		t.Fatalf("update 1 altered foreign mcp server:\n%s", gotMCP1)
	}

	// Update 2: 1.0.3 -> 1.0.4, then delete old 1.0.2 dir
	runOneUpdate("1.0.3", "1.0.4")
	if err := os.RemoveAll(dir102); err != nil {
		t.Fatal(err)
	}

	// Verify hook command in hooks.json still points to <app>/current/a4sx and executes 1.0.4!
	var doc2 map[string]any
	got2, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got2, &doc2); err != nil {
		t.Fatal(err)
	}
	group2, _ := doc2["a4sx-mesh-guard"].(map[string]any)
	if _, hasPre := group2["PreToolUse"]; hasPre {
		t.Fatalf("after 2 updates, PreToolUse should still be absent:\n%s", got2)
	}
	ss2, _ := group2["SessionStart"].([]any)
	h2, _ := ss2[0].(map[string]any)
	cmd2, _ := h2["command"].(string)
	if !strings.HasPrefix(cmd2, `"`+wantCurExe+`" agy-plugin hook `) {
		t.Fatalf("after 2 updates, hook command = %q, want prefix %q", cmd2, `"`+wantCurExe+`"`)
	}
	out, err := exec.Command(wantCurExe).Output()
	if err != nil {
		t.Fatalf("executing %q failed: %v", wantCurExe, err)
	}
	if strings.TrimSpace(string(out)) != "1.0.4 impl:go" {
		t.Fatalf("hook exe output = %q, want '1.0.4 impl:go'", strings.TrimSpace(string(out)))
	}
	// Sanity-check agyplugin helper doesn't fail on healthy state.
	if _, err := agyplugin.RefreshGuardHookExePath(agyplugin.RefreshGuardHookOpts{HomeDir: home, ExePath: wantCurExe}); err != nil {
		t.Fatalf("RefreshGuardHookExePath: %v", err)
	}
}
