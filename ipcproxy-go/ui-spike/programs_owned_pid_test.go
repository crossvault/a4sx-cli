package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
)

// A launch that ended abruptly leaves its launch-*.json, and Windows gives its pid to the next program soon. When that is
// the terminal the person opened Claude Code in, their chat must not count as a cell a4sx started: Restart and Update
// would end it.
func TestOwnedCellsNeedTheSupervisorThatWroteTheFile(t *testing.T) {
	seedCand8gCells(t, cli.Cell{Name: "build-box", InstanceID: "ins_0123456789abcdef0123456789abcdef", MeshID: ""})
	dir := launch.AgentStateDir("build-box")
	if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(-time.Hour).Unix()
	doc, _ := json.Marshal(map[string]any{"v": 1, "pid": os.Getpid(), "started": started, "cwd": "x"})
	if err := cli.WritePrivate(filepath.Join(dir, "launch-main.json"), doc); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(dir, "launch-main.lock"), nil); err != nil {
		t.Fatal(err)
	}
	entry := ProgramLiveEntry{ID: "claude-code", Processes: []ProgramLiveProcess{{PID: 4101, ParentPID: os.Getpid(), StartTimeUnixNano: (started + 60) * int64(time.Second)}}}
	owned := func(supervisor []ProcSample) int {
		got, err := defaultOwnedA4sxCells(context.Background(), nil, entry, func(context.Context) ([]ProcSample, error) { return supervisor, nil })
		if err != nil {
			t.Fatal(err)
		}
		return len(got)
	}
	at := func(sec int64) []ProcSample {
		return []ProcSample{{PID: os.Getpid(), StartTimeUnixNano: sec * int64(time.Second)}}
	}
	if n := owned(at(started - 1)); n != 1 {
		t.Fatalf("the supervisor that wrote the file: %d owned cells, want 1", n)
	}
	if n := owned(at(started + 30)); n != 0 {
		t.Fatalf("another program with the same pid: %d owned cells, want 0", n)
	}
	if n := owned(nil); n != 0 {
		t.Fatalf("a supervisor that can't be looked at: %d owned cells, want 0", n)
	}
}
