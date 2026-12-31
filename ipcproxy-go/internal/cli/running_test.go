package cli

import "testing"

// #3389 S2 (M4a): RunningCells must mark another user's agy-attach proxy with RunWhyOtherUserText
// so `mesh cell stop` (especially if run as root) refuses to signal another user's proxy.
func TestRunningCellsMarksOtherUserAgyProxy(t *testing.T) {
	const iid = "ins_0123456789abcdef0123456789abcdef"

	otherAgy := classifyRunningCell(iid, "bob", 4242, &ProcFacts{
		Start: "1000",
		Mine:  false,
		Argv:  []string{"a4sx-ipc-proxy", "run", "--mesh-cell", iid, "--harness-kind", AgyAttachHarness},
	})
	if otherAgy.HarnessKind != AgyAttachHarness || otherAgy.Attached || otherAgy.Why != RunWhyOtherUserText {
		t.Fatalf("M4a violation: other-user agy proxy not marked: %+v", otherAgy)
	}

	ownAgy := classifyRunningCell(iid, "bob", 4243, &ProcFacts{
		Start: "1001",
		Mine:  true,
		Argv:  []string{"a4sx-ipc-proxy", "run", "--mesh-cell", iid, "--harness-kind", AgyAttachHarness},
	})
	if ownAgy.HarnessKind != AgyAttachHarness || ownAgy.Attached || ownAgy.Why != "" {
		t.Fatalf("own agy proxy unexpected row: %+v", ownAgy)
	}

	otherCC := classifyRunningCell(iid, "bob", 4244, &ProcFacts{
		Start: "1002",
		Mine:  false,
		Argv:  []string{"a4sx-ipc-proxy", "run", "--mesh-cell", iid, "--harness-kind", CellAttachHarness},
	})
	if otherCC.HarnessKind != CellAttachHarness || otherCC.Attached || otherCC.Why != RunWhyOtherUserText {
		t.Fatalf("other-user claude-attach proxy unexpected row: %+v", otherCC)
	}

	for _, kind := range []string{MCPAttachHarness, "mcp_attach"} {
		ownMCP := classifyRunningCell(iid, "oc", 4245, &ProcFacts{
			Start: "1003",
			Mine:  true,
			Argv:  []string{"a4sx-ipc-proxy", "run", "--mesh-cell", iid, "--harness-kind", kind, "--harness", "opencode"},
		})
		if ownMCP.HarnessKind != kind || !ownMCP.Attached || ownMCP.Why != "" {
			t.Fatalf("own %s proxy must be classified as attached: %+v", kind, ownMCP)
		}
		otherMCP := classifyRunningCell(iid, "oc", 4246, &ProcFacts{
			Start: "1004",
			Mine:  false,
			Argv:  []string{"a4sx-ipc-proxy", "run", "--mesh-cell", iid, "--harness-kind", kind},
		})
		if otherMCP.HarnessKind != kind || otherMCP.Attached || otherMCP.Why != RunWhyOtherUserText {
			t.Fatalf("other-user %s proxy must be refused: %+v", kind, otherMCP)
		}
	}
}

// The a4sx of a launch that is gone (its parent is launchd now) is an orphan only on macOS, only when it is ours, and only
// when a launch had started it.
func TestRunningCellsKnowsAnOrphan(t *testing.T) {
	defer func(old bool) { orphansGoToInit = old }(orphansGoToInit)
	const iid = "ins_0123456789abcdef0123456789abcdef"
	launched := []string{"a4sx-ipc-proxy", "run", "--mesh-cell", iid, "--harness-pid", "4000"}
	for _, c := range []struct {
		name  string
		mac   bool
		proxy ProcFacts
		want  bool
	}{
		{"launcher gone", true, ProcFacts{Argv: launched, PPid: 1, Start: "1", Mine: true}, true},
		{"not macOS", false, ProcFacts{Argv: launched, PPid: 1, Start: "1", Mine: true}, false},
		{"another user's", true, ProcFacts{Argv: launched, PPid: 1, Start: "1"}, false},
		{"parent unreadable", true, ProcFacts{Argv: launched, PPid: 1 << 30, Start: "1", Mine: true}, false},
		{"no launch started it", true, ProcFacts{Argv: launched[:4], PPid: 1, Start: "1", Mine: true}, false},
	} {
		orphansGoToInit = c.mac
		r := classifyRunningCell(iid, "bob", 4242, &c.proxy)
		if r.Orphan != c.want || r.LauncherPid != 0 || r.Why == "" {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
}
