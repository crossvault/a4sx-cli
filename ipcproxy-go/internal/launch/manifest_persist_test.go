package launch

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

func TestLaunchPersistsHostManifestTarget(t *testing.T) {
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "cfg")
	stateHome := filepath.Join(tmp, "state")
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("APPDATA", cfgHome)
	t.Setenv("LOCALAPPDATA", stateHome)
	bin := buildFakeHelper(t)

	writeStoredCellFixture(t, "msh_0001", "runner", "ins_launch01", "example.invalid", "secret-launch-key-not-in-manifest")

	var out, errb bytes.Buffer
	launchArgs := []string{"--cell", "runner", "--local-login"}
	if runtime.GOOS == "darwin" {
		launchArgs = append(launchArgs, "--mesh-reduced-isolation")
	}
	rc := RunWithDeps(
		launchArgs,
		cli.Streams{Out: &out, Err: &errb},
		Deps{
			ClaudeBin: bin,
			SkipProxy: true,
			Cwd:       t.TempDir(),
			Env:       append(os.Environ(), "FAKE_MODE=harness", "FAKE_SLEEP_MS=20", "FAKE_EXIT=0"),
		},
	)
	if rc != 0 {
		t.Fatalf("launch RunWithDeps rc=%d err=%s", rc, errb.String())
	}

	m, err := orchestrator.LoadHostManifest("")
	if err != nil {
		t.Fatalf("LoadHostManifest: %v", err)
	}
	if len(m.Targets) != 1 {
		t.Fatalf("expected 1 manifest target, got %+v", m.Targets)
	}
	got := m.Targets[0]
	if got.InstanceID != "ins_launch01" || got.CellName != "runner" || got.Harness != cli.CellAttachHarness {
		t.Fatalf("unexpected manifest target: %+v", got)
	}
}

// PRE-GUIDANCE-PATH-WORKS: after `cell detach` keeps/sets the
// `stopped` sentinel, running `a4sx launch --cell <name>` succeeds and explicitly clears
// the kept stop mark.
func TestPreGuidancePathWorksAfterDetachLaunchClearsStopMark(t *testing.T) {
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "cfg")
	stateHome := filepath.Join(tmp, "state")
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("APPDATA", cfgHome)
	t.Setenv("LOCALAPPDATA", stateHome)
	bin := buildFakeHelper(t)

	writeStoredCellFixture(t, "msh_0001", "runner", "ins_launch02", "example.invalid", "secret-launch-key-kept")

	// Simulate post-detach state: stopped sentinel is set.
	ccattach.StopMark("ins_launch02", true)
	if !ccattach.Stopped("ins_launch02") {
		t.Fatal("expected stopped sentinel to be set before launch")
	}

	var out, errb bytes.Buffer
	launchArgs := []string{"--cell", "runner", "--local-login"}
	if runtime.GOOS == "darwin" {
		launchArgs = append(launchArgs, "--mesh-reduced-isolation")
	}
	rc := RunWithDeps(
		launchArgs,
		cli.Streams{Out: &out, Err: &errb},
		Deps{
			ClaudeBin: bin,
			SkipProxy: true,
			Cwd:       t.TempDir(),
			Env:       append(os.Environ(), "FAKE_MODE=harness", "FAKE_SLEEP_MS=20", "FAKE_EXIT=0"),
		},
	)
	if rc != 0 {
		t.Fatalf("launch after detach failed: rc=%d err=%s", rc, errb.String())
	}
	if ccattach.Stopped("ins_launch02") {
		t.Fatal("PRE-GUIDANCE-PATH-WORKS violation: launch --cell did not clear kept stopped sentinel")
	}
	m, err := orchestrator.LoadHostManifest("")
	if err != nil || len(m.Targets) != 1 || m.Targets[0].InstanceID != "ins_launch02" {
		t.Fatalf("unexpected manifest after launch: m=%+v err=%v", m, err)
	}
}
