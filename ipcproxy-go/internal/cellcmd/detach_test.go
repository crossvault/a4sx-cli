package cellcmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func setupDetachEnv(t *testing.T) (stateHome, keyPath string) {
	t.Helper()
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "cfg")
	stateHome = filepath.Join(tmp, "state")
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("APPDATA", cfgHome)
	t.Setenv("LOCALAPPDATA", stateHome)

	origRunning := detachRunningCells
	origHost := detachInAgentHost
	detachRunningCells = func() []cli.RunningCell { return nil }
	detachInAgentHost = func(cli.Cell) cli.Obj { return nil }
	t.Cleanup(func() {
		detachRunningCells = origRunning
		detachInAgentHost = origHost
	})

	meshDir := filepath.Join(cli.CellsRoot(), "msh_0001")
	if err := os.MkdirAll(cli.StateHome(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := pf.SecureDir(meshDir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	keyPath = filepath.Join(meshDir, "worker.key")
	if err := cli.WritePrivate(keyPath, []byte("secret-cell-key-kept\n")); err != nil {
		t.Fatal(err)
	}
	meta, _ := json.MarshalIndent(map[string]any{
		"scopes":      []string{"mesh:join"},
		"meshes":      []string{"msh_0001"},
		"name":        "worker",
		"instance_id": "ins_detach01",
		"cells":       []string{"ins_detach01"},
		"base":        "example.invalid",
		"mesh_name":   "team",
	}, "", "  ")
	if err := cli.WritePrivate(filepath.Join(meshDir, "worker.json"), meta); err != nil {
		t.Fatal(err)
	}
	return stateHome, keyPath
}

func runDetachCLI(argv []string) (rc int, out, errOut string) {
	var ob, eb strings.Builder
	s := cli.Streams{Out: &ob, Err: &eb}
	r, err := Detach(s, argv)
	rc = cli.Finish(s, r, err)
	return rc, ob.String(), eb.String()
}

func TestDetachMissingAs(t *testing.T) {
	setupDetachEnv(t)
	rc, _, errOut := runDetachCLI(nil)
	if rc != 1 {
		t.Fatalf("rc=%d, want 1", rc)
	}
	want := cli.Format(cli.CellDetachTextMissingAs, "prog", cli.Prog)
	if !strings.Contains(errOut, want) {
		t.Fatalf("stderr = %q, want %q", errOut, want)
	}

	rc, out, _ := runDetachCLI([]string{"--json"})
	if rc != 1 {
		t.Fatalf("json rc=%d, want 1", rc)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("json unmarshal: %v (out=%q)", err, out)
	}
	errObj, _ := doc["error"].(map[string]any)
	if errObj["code"] != "missing_as" {
		t.Fatalf("error code = %v, want missing_as", errObj["code"])
	}
}

func TestDetachRefusesRunning(t *testing.T) {
	setupDetachEnv(t)
	if err := orchestrator.UpsertHostManifestTarget("", orchestrator.HostManifestTarget{
		InstanceID: "ins_detach01", CellName: "worker", Harness: "claude-code",
	}); err != nil {
		t.Fatal(err)
	}

	t.Run("via_running_cells", func(t *testing.T) {
		detachRunningCells = func() []cli.RunningCell {
			return []cli.RunningCell{{InstanceID: "ins_detach01", Name: "worker"}}
		}
		detachInAgentHost = func(cli.Cell) cli.Obj { return nil }
		rc, _, errOut := runDetachCLI([]string{"--as", "worker"})
		if rc != 1 {
			t.Fatalf("rc=%d, want 1", rc)
		}
		want := cli.Format(cli.CellDetachTextRunning, "prog", cli.Prog, "name", "worker")
		if !strings.Contains(errOut, want) {
			t.Fatalf("stderr = %q, want %q", errOut, want)
		}
	})

	t.Run("via_agent_host", func(t *testing.T) {
		detachRunningCells = func() []cli.RunningCell { return nil }
		detachInAgentHost = func(cli.Cell) cli.Obj { return cli.Obj{{K: "pid", V: 123}} }
		rc, _, errOut := runDetachCLI([]string{"--as", "worker"})
		if rc != 1 {
			t.Fatalf("rc=%d, want 1", rc)
		}
		want := cli.Format(cli.CellDetachTextRunning, "prog", cli.Prog, "name", "worker")
		if !strings.Contains(errOut, want) {
			t.Fatalf("stderr = %q, want %q", errOut, want)
		}
	})

	m, err := orchestrator.LoadHostManifest("")
	if err != nil || len(m.Targets) != 1 {
		t.Fatalf("manifest should be untouched: m=%+v err=%v", m, err)
	}
}

func TestDetachNotAttachedLeavesNothingChanged(t *testing.T) {
	setupDetachEnv(t)
	rc, _, errOut := runDetachCLI([]string{"--as", "worker"})
	if rc != 1 {
		t.Fatalf("rc=%d, want 1", rc)
	}
	want := cli.Format(cli.CellDetachTextNotAttached, "prog", cli.Prog, "name", "worker")
	if !strings.Contains(errOut, want) {
		t.Fatalf("stderr = %q, want %q", errOut, want)
	}
	// Not attached must not create a stopped sentinel.
	if ccattach.Stopped("ins_detach01") {
		t.Fatal("not-attached detach should not create stopped sentinel")
	}
}

func TestDetachRemovesBindingsManifestKeepsStopMarkAndKeepsKey(t *testing.T) {
	_, keyPath := setupDetachEnv(t)

	// Seed bindings.json (2 sessions for worker + 1 for another cell).
	d, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	bObj := cli.Obj{
		{K: "v", V: 1},
		{K: "seq", V: 10},
		{K: "sessions", V: cli.Obj{
			{K: "sess-1", V: cli.Obj{{K: "cell", V: "worker"}, {K: "instance_id", V: "ins_detach01"}, {K: "seq", V: 1}}},
			{K: "sess-2", V: cli.Obj{{K: "cell", V: "worker"}, {K: "instance_id", V: "ins_detach01"}, {K: "seq", V: 2}}},
			{K: "sess-keep", V: cli.Obj{{K: "cell", V: "other"}, {K: "instance_id", V: "ins_other99"}, {K: "seq", V: 3}}},
		}},
	}
	if err := ccattach.Write(filepath.Join(d, "bindings.json"), bObj); err != nil {
		t.Fatal(err)
	}

	// Seed host-manifest.json (worker + other).
	if err := orchestrator.UpsertHostManifestTarget("", orchestrator.HostManifestTarget{
		InstanceID: "ins_detach01", CellName: "worker", Harness: "claude-code",
	}); err != nil {
		t.Fatal(err)
	}
	if err := orchestrator.UpsertHostManifestTarget("", orchestrator.HostManifestTarget{
		InstanceID: "ins_other99", CellName: "other", Harness: "agy-attach",
	}); err != nil {
		t.Fatal(err)
	}

	// Seed existing StopMark (from `mesh cell stop`): B1 requires detach to KEEP it set!
	ccattach.StopMark("ins_detach01", true)
	if !ccattach.Stopped("ins_detach01") {
		t.Fatal("expected StopMark to be set")
	}

	rc, out, errOut := runDetachCLI([]string{"--as", "worker", "--json"})
	if rc != 0 || errOut != "" {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("json unmarshal: %v", err)
	}
	if doc["v"] != float64(1) || doc["ok"] != true || doc["detached"] != true ||
		doc["cell"] != "worker" || doc["instance_id"] != "ins_detach01" ||
		doc["removed_bindings"] != float64(2) || doc["removed_manifest"] != true {
		t.Fatalf("unexpected JSON: %#v", doc)
	}

	// Verify bindings.json kept only sess-keep.
	afterB := ccattach.ReadBindings(d)
	if len(afterB.Sessions) != 1 || afterB.Get("sess-keep") == nil {
		t.Fatalf("unexpected remaining bindings: %+v", afterB.Sessions)
	}

	// Verify host-manifest.json kept only ins_other99.
	m, err := orchestrator.LoadHostManifest("")
	if err != nil || len(m.Targets) != 1 || m.Targets[0].InstanceID != "ins_other99" {
		t.Fatalf("unexpected remaining manifest: %+v err=%v", m, err)
	}

	// B1: StopMark MUST remain set so a running orchestrator never revives the detached cell!
	if !ccattach.Stopped("ins_detach01") {
		t.Fatal("B1 violation: detach cleared StopMark; stopped sentinel must stay set")
	}

	// Verify stored key kept intact!
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil || strings.TrimSpace(string(keyBytes)) != "secret-cell-key-kept" {
		t.Fatalf("stored key not kept: %q err=%v", string(keyBytes), err)
	}
}

func TestDetachSetsStopMarkWhenNotPreviouslySet(t *testing.T) {
	setupDetachEnv(t)
	if err := orchestrator.UpsertHostManifestTarget("", orchestrator.HostManifestTarget{
		InstanceID: "ins_detach01", CellName: "worker", Harness: "claude-code",
	}); err != nil {
		t.Fatal(err)
	}
	if ccattach.Stopped("ins_detach01") {
		t.Fatal("expected no initial StopMark")
	}

	rc, out, errOut := runDetachCLI([]string{"--as", "worker"})
	if rc != 0 || errOut != "" {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
	want := cli.Format(cli.CellDetachTextDone, "prog", cli.Prog, "name", "worker")
	if strings.TrimSpace(out) != want {
		t.Fatalf("stdout = %q, want %q", strings.TrimSpace(out), want)
	}
	// B1: detach must set the stopped sentinel even if none was previously present.
	if !ccattach.Stopped("ins_detach01") {
		t.Fatal("B1 violation: detach did not write stopped sentinel")
	}
}

func TestDetachCorruptManifestRefusesWithoutMutatingBindings(t *testing.T) {
	setupDetachEnv(t)

	// Seed a valid binding in bindings.json.
	d, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	bObj := cli.Obj{
		{K: "v", V: 1},
		{K: "seq", V: 1},
		{K: "sessions", V: cli.Obj{
			{K: "sess-1", V: cli.Obj{{K: "cell", V: "worker"}, {K: "instance_id", V: "ins_detach01"}, {K: "seq", V: 1}}},
		}},
	}
	if err := ccattach.Write(filepath.Join(d, "bindings.json"), bObj); err != nil {
		t.Fatal(err)
	}

	// Write corrupt host-manifest.json (N2: pre-flight parse must refuse BEFORE mutating bindings.json!).
	mp := orchestrator.DefaultHostManifestPath()
	if err := os.MkdirAll(filepath.Dir(mp), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mp, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}

	rc, _, errOut := runDetachCLI([]string{"--as", "worker"})
	if rc != 1 {
		t.Fatalf("rc=%d, want 1 (err=%q)", rc, errOut)
	}
	if !strings.Contains(errOut, "could not detach cell «worker»") {
		t.Fatalf("unexpected stderr: %q", errOut)
	}

	// Verify bindings.json was NOT modified and stopped sentinel was NOT written!
	afterB := ccattach.ReadBindings(d)
	if len(afterB.Sessions) != 1 || afterB.Get("sess-1") == nil {
		t.Fatalf("N2 violation: bindings.json was mutated despite corrupt host-manifest.json: %+v", afterB.Sessions)
	}
	if ccattach.Stopped("ins_detach01") {
		t.Fatal("N2 violation: stopped sentinel written despite corrupt host-manifest.json")
	}
}

func TestDetachUnsafeManifestRefusesWithoutMutatingBindings(t *testing.T) {
	setupDetachEnv(t)

	// Seed a valid binding in bindings.json.
	d, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	bObj := cli.Obj{
		{K: "v", V: 1},
		{K: "seq", V: 1},
		{K: "sessions", V: cli.Obj{
			{K: "sess-1", V: cli.Obj{{K: "cell", V: "worker"}, {K: "instance_id", V: "ins_detach01"}, {K: "seq", V: 1}}},
		}},
	}
	if err := ccattach.Write(filepath.Join(d, "bindings.json"), bObj); err != nil {
		t.Fatal(err)
	}

	// Make host-manifest.json a symlink.
	mp := orchestrator.DefaultHostManifestPath()
	if err := os.MkdirAll(filepath.Dir(mp), 0o700); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(realFile, []byte(`{"v":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realFile, mp); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}

	rc, _, errOut := runDetachCLI([]string{"--as", "worker"})
	if rc != 1 {
		t.Fatalf("rc=%d, want 1", rc)
	}
	want := cli.Format(cli.CellDetachTextUnsafePath, "prog", cli.Prog, "path", mp)
	if !strings.Contains(errOut, want) {
		t.Fatalf("stderr = %q, want %q", errOut, want)
	}

	// Verify bindings.json was NOT modified ("Nothing was changed.").
	afterB := ccattach.ReadBindings(d)
	if len(afterB.Sessions) != 1 || afterB.Get("sess-1") == nil {
		t.Fatalf("bindings.json was mutated despite unsafe manifest path: %+v", afterB.Sessions)
	}
}
