package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestCand3ImportFlowsDisabledInGo(t *testing.T) {
	if status.ImportFlowsUIEnabled {
		t.Fatal("status.ImportFlowsUIEnabled must be false in cand3")
	}

	called := false
	runner := &status.ActionRunner{
		CLI: status.Amdx{},
		RunCmd: func(_ context.Context, _ []string) (status.CommandOutput, error) {
			called = true
			return status.CommandOutput{}, nil
		},
	}

	r := runner.ImportMeshPolicyFlows(context.Background(), "msh_abc123")
	if r.OK || !r.Unavailable || r.Summary != "not available in this version" {
		t.Fatalf("ActionRunner.ImportMeshPolicyFlows unexpected result: %+v", r)
	}

	u := &UI{}
	ur := u.ImportMeshPolicyFlows("msh_abc123")
	if ur.OK || !ur.Unavailable || ur.Summary != "not available in this version" {
		t.Fatalf("UI.ImportMeshPolicyFlows unexpected result: %+v", ur)
	}
	if called {
		t.Fatal("a4sx.exe RunCmd must never be invoked when ImportFlowsUIEnabled is false")
	}
}

func TestCand3ImportFlowsHiddenInAssets(t *testing.T) {
	idxHTML, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	if !strings.Contains(string(idxHTML), `<div id="ptools-import-flows-card" class="panel-card mb-10" hidden>`) {
		t.Error("assets/index.html must hide #ptools-import-flows-card")
	}

	appJS, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(appJS)
	if !strings.Contains(js, "const IMPORT_FLOWS_UI_ENABLED = false;") {
		t.Error("assets/app.js must define IMPORT_FLOWS_UI_ENABLED = false")
	}
	if !strings.Contains(js, `if (IMPORT_FLOWS_UI_ENABLED && $("#ptools-import-flows-btn"))`) {
		t.Error("assets/app.js must guard #ptools-import-flows-btn click handler")
	}
}
