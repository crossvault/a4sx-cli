package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

type fakeAutostartOpenAgainSys struct {
	targets []openagain.Target
	looks   map[string]openagain.Look
	opened  []string
}

func (f *fakeAutostartOpenAgainSys) SessionKey() string                  { return "win-session-1" }
func (f *fakeAutostartOpenAgainSys) StartedBySignIn() bool               { return true }
func (f *fakeAutostartOpenAgainSys) Away() bool                          { return false }
func (f *fakeAutostartOpenAgainSys) Targets([]string) []openagain.Target { return f.targets }
func (f *fakeAutostartOpenAgainSys) OwnStartOff(openagain.Target) bool   { return true }
func (f *fakeAutostartOpenAgainSys) Look(t openagain.Target) openagain.Look {
	if l, ok := f.looks[t.Key]; ok {
		return l
	}
	return openagain.Look{State: openagain.Missing}
}
func (f *fakeAutostartOpenAgainSys) Open(t openagain.Target) error {
	f.opened = append(f.opened, t.Key)
	return nil
}

// TestCellAutostartAndOpenAgainNeverStartSameCellTwice proves that enabling
// per-cell autostart alongside "Open again" never starts the same cell twice:
//   - A cell already running (started by autostart) is observed as Running and never opened again.
//   - A cell with autostart turned off (comes_back_after_restart=false) is HeldOff and never opened.
//   - A cell marked stopped by the user has Stopped=true and is never opened.
func TestCellAutostartAndOpenAgainNeverStartSameCellTwice(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	const (
		runningID = "ins_00000000000000b1"
		offID     = "ins_00000000000000b2"
		stoppedID = "ins_00000000000000b3"
	)
	work := againFolder(t)
	againStore(t, "run-cell", runningID, work)
	againRecord(t, "run-cell", runningID, func(r *launch.StartRecord) { r.Folder = work })

	againStore(t, "off-cell", offID, work)
	againBind(t, "sid-off", "off-cell", offID, "cursor")
	bPath := filepath.Join(ccattach.Root(), "bindings.json")
	raw, err := os.ReadFile(bPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["sessions"].(map[string]any)["sid-off"].(map[string]any)["comes_back_after_restart"] = false
	patched, _ := json.Marshal(doc)
	if err := cli.WritePrivate(bPath, patched); err != nil {
		t.Fatal(err)
	}

	againStore(t, "stop-cell", stoppedID, work)
	againRecord(t, "stop-cell", stoppedID, func(r *launch.StartRecord) { r.Folder = work })
	sum := sha256.Sum256([]byte(stoppedID))
	stopDir := filepath.Join(cli.StateA4sx(), "attach", "p", hex.EncodeToString(sum[:])[:16])
	if err := os.MkdirAll(stopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(stopDir, "stopped"), []byte("1\n")); err != nil {
		t.Fatal(err)
	}

	cells := againCells([]string{runningID, offID, stoppedID})
	targets := againTargets(cells, func(kind string) bool { return kind == "cursor" })
	if len(targets) != 3 {
		t.Fatalf("expected 3 targets, got %d: %+v", len(targets), targets)
	}

	byKey := map[string]openagain.Target{}
	for _, tg := range targets {
		byKey[tg.Key] = tg
	}
	if got := byKey[againProgramKey+"cursor"].Held; got != openagain.HeldOff {
		t.Fatalf("cell with autostart off must be HeldOff, got %q", got)
	}
	if got := byKey[againCellKey+stoppedID].Stopped; !got {
		t.Fatalf("user-stopped cell must have Stopped=true")
	}

	now := time.Unix(1_800_000_000, 0)
	sys := &fakeAutostartOpenAgainSys{
		targets: targets,
		looks: map[string]openagain.Look{
			// Autostart already brought run-cell up before Open again ticks.
			againCellKey + runningID: {State: openagain.Running, Window: true},
		},
	}
	eng := openagain.New(cli.StateA4sx(), cli.StateHome(), sys, func() time.Time { return now })
	fresh := map[string]string{
		runningID: byKey[againCellKey+runningID].Start,
		stoppedID: byKey[againCellKey+stoppedID].Start,
	}
	if err := eng.SetChoice(true, []string{runningID, offID, stoppedID}, fresh); err != nil {
		t.Fatalf("SetChoice failed: %v", err)
	}
	eng.Tick()
	if len(sys.opened) != 0 {
		t.Fatalf("expected 0 duplicate Open calls when autostart already started cell, got %v", sys.opened)
	}
}
