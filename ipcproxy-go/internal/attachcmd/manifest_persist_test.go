package attachcmd

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

func TestUpsertManifestForAttach(t *testing.T) {
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("LOCALAPPDATA", stateHome)

	ccCell := cli.Cell{StoredCell: cli.StoredCell{
		Name:       "cc-worker",
		InstanceID: "ins_ccattach01",
		MeshID:     "msh_0001",
	}}
	upsertManifestForAttach(ccCell, cli.CellAttachHarness)

	agyCell := cli.Cell{StoredCell: cli.StoredCell{
		Name:       "agy-worker",
		InstanceID: "ins_agyattach02",
		MeshID:     "msh_0001",
	}}
	upsertManifestForAttach(agyCell, cli.AgyAttachHarness)

	m, err := orchestrator.LoadHostManifest("")
	if err != nil {
		t.Fatalf("LoadHostManifest: %v", err)
	}
	if len(m.Targets) != 2 {
		t.Fatalf("expected 2 manifest targets, got %+v", m.Targets)
	}
	if m.Targets[0].InstanceID != "ins_ccattach01" || m.Targets[0].CellName != "cc-worker" ||
		m.Targets[0].Harness != cli.CellAttachHarness {
		t.Fatalf("unexpected cc target: %+v", m.Targets[0])
	}
	if m.Targets[1].InstanceID != "ins_agyattach02" || m.Targets[1].CellName != "agy-worker" ||
		m.Targets[1].Harness != cli.AgyAttachHarness {
		t.Fatalf("unexpected agy target: %+v", m.Targets[1])
	}
}

// PRE-GUIDANCE-PATH-WORKS: after `cell detach` keeps/sets the
// `stopped` sentinel, running `a4sx cell attach --as <name>` explicitly clears the kept
// stop mark and re-adds the cell to host-manifest.json without setting autostart.
func TestPreGuidancePathWorksAfterDetachAttachClearsStopMark(t *testing.T) {
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("LOCALAPPDATA", stateHome)

	cell := cli.Cell{StoredCell: cli.StoredCell{
		Name:       "reattach-worker",
		InstanceID: "ins_reattach01",
		MeshID:     "msh_0001",
	}}
	// Simulate post-detach state: stopped sentinel is set.
	ccattach.StopMark(cell.InstanceID, true)
	if !ccattach.Stopped(cell.InstanceID) {
		t.Fatal("expected stopped sentinel to be set before attach")
	}

	upsertManifestForAttach(cell, cli.CellAttachHarness)

	if ccattach.Stopped(cell.InstanceID) {
		t.Fatal("PRE-GUIDANCE-PATH-WORKS violation: cell attach did not clear kept stopped sentinel")
	}
	m, err := orchestrator.LoadHostManifest("")
	if err != nil || len(m.Targets) != 1 || m.Targets[0].InstanceID != cell.InstanceID {
		t.Fatalf("unexpected manifest after attach: m=%+v err=%v", m, err)
	}
}
