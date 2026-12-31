package main

import (
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Opening More > Programs mustn't wait for a4sx and the server: it shows the cells the app last read. What stops a
// program reads them anew.
func TestProgramsPageShowsTheLastReadCells(t *testing.T) {
	t.Setenv("A4SX_APP_PROGRAMS_LIVE", "1")
	reads := 0
	u := &UI{takeFn: func(status.Amdx) status.Snapshot { reads++; return status.Snapshot{} }}
	u.snap = &status.Snapshot{}
	u.lastProgramsLiveCells(t.Context())
	if reads != 0 {
		t.Fatalf("the page asked for %d fresh reads", reads)
	}
	u.readFreshProgramsLiveCells(t.Context())
	if reads != 1 {
		t.Fatalf("a restart reads the cells anew: %d reads", reads)
	}
	src, _ := os.ReadFile("programs_live_rpc.go")
	page, _, _ := strings.Cut(string(src), "// lastProgramsLiveCells")
	if !strings.Contains(page, "u.lastProgramsLiveCells(ctx)") {
		t.Fatal("GetProgramsLiveStatus doesn't use the last read cells")
	}
}

// The live page shows a hidden button of the old list in its own row: the menu must open there, not in the window's corner.
func TestProgramsMenuOpensAtTheShownButton(t *testing.T) {
	app, _ := os.ReadFile("assets/app.js")
	live, _ := os.ReadFile("assets/programs_live.js")
	if !strings.Contains(string(app), "(anchorBtn.shownAs || anchorBtn).getBoundingClientRect()") || !strings.Contains(string(live), "act.origBtn.shownAs = proxyBtn") {
		t.Fatal("the menu is placed at the hidden button")
	}
}

// The stored list of cells doesn't say which program a cell runs in. Seen in the packed app: two running Claude Code cells,
// and the page said "No cells" beside Claude Code.
func TestProgramsPageFindsTheProgramOfARunningCell(t *testing.T) {
	cell := func(name, mesh string) map[string]any { return map[string]any{"name": name, "mesh_id": mesh} }
	snap := &status.Snapshot{
		Cells: []any{cell("alice", "msh_a"), cell("bob", "msh_a"), cell("carl", "msh_a"), cell("alice", "msh_b")},
		Proxies: map[string]status.ProxyStatus{
			"alice": {MeshID: "msh_a", Reachable: true, Harness: "claude-attach"},
			"bob":   {MeshID: "msh_a", Reachable: true, AgyAttach: true},
			"carl":  {MeshID: "msh_a", Reachable: true},
		},
	}
	cells, ok := extractProgramLiveCellsFromSnapshot(snap)
	if !ok || len(cells) != 4 {
		t.Fatalf("cells: %v %v", cells, ok)
	}
	for i, want := range []string{"claude-code", "antigravity", "", ""} {
		if got := normalizeLiveHarnessID(cells[i].Harness); got != want {
			t.Errorf("%s in %s: %q, want %q", cells[i].Name, cells[i].MeshID, got, want)
		}
	}
	if !runningCellOfNoKnownProgram(cells) || checkLiveCellsNamedForProgram(cells, true, "antigravity") {
		t.Error("carl runs, and nobody knows where: no restart, and no \"No cells\"")
	}
	if runningCellOfNoKnownProgram(append(cells[:2:2], cells[3])) {
		t.Error("the stopped alice of the other mesh isn't a running cell")
	}
}

// The website has no page /account/billing: billing is a part of the account page.
func TestBillingLinkOpensThePartOfTheAccountPage(t *testing.T) {
	app, _ := os.ReadFile("assets/app.js")
	if strings.Contains(string(app), "/account/billing") || !strings.Contains(string(app), `webBaseURL() + "/account#billing"`) {
		t.Fatal("Billing & receipts opens a page that isn't there")
	}
}
