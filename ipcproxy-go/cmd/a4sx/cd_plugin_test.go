package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

func TestCDPluginCommandRegisteredAndNothingFirst(t *testing.T) {
	if _, ok := commands["cd-plugin"]; !ok {
		t.Fatalf("cd-plugin command not registered")
	}
	if !nothingFirst["cd-plugin"] {
		t.Fatalf("cd-plugin must be in nothingFirst to skip legacy config migration")
	}
}

func TestCDPluginRunMCPStdio(t *testing.T) {
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n")
	var out, errBuf bytes.Buffer
	rc := cdplugin.Run([]string{"mcp", "--attach-dir", t.TempDir()}, in, &out, &errBuf)
	if rc != 0 {
		t.Fatalf("cdplugin.Run rc = %d, stderr = %q", rc, errBuf.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
		t.Fatalf("decode response: %v (%q)", err, out.String())
	}
	tools := resp["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 5 {
		t.Fatalf("tools count = %d, want 5", len(tools))
	}
}

func TestOrchestrateClaudeDesktopTarget(t *testing.T) {
	var gotDir, gotIID, gotHarness string
	oldStart := orchestratorStartHarnessFunc
	oldLive := orchestratorHasLiveSession
	orchestratorHasLiveSession = func(orchestrator.Target) bool { return true }
	orchestratorStartHarnessFunc = func(attachDir, iid, harness string) {
		gotDir, gotIID, gotHarness = attachDir, iid, harness
	}
	defer func() {
		orchestratorStartHarnessFunc = oldStart
		orchestratorHasLiveSession = oldLive
	}()

	target := orchestrator.Target{
		InstanceID: "ins_OrchCD01",
		CellName:   "cdcell",
		Harness:    "claude-desktop",
		AttachDir:  t.TempDir(),
		Autostart:  true,
	}
	if err := defaultOrchestratorStarter(context.Background(), target); err != nil {
		t.Fatalf("defaultOrchestratorStarter: %v", err)
	}
	if gotDir != target.AttachDir || gotIID != target.InstanceID || gotHarness != "claude-desktop" {
		t.Fatalf("got (%q, %q, %q), want (%q, %q, %q)", gotDir, gotIID, gotHarness, target.AttachDir, target.InstanceID, "claude-desktop")
	}
}
