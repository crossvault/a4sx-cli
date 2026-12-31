package orchestrator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func writeTestBindingsJSON(t *testing.T, attachDir, body string) {
	t.Helper()
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatalf("mkdir attachDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(body), 0o600); err != nil {
		t.Fatalf("write bindings.json: %v", err)
	}
}

func writeLiveTestSessionsJSON(t *testing.T, attachDir string, liveSIDs ...string) {
	t.Helper()
	if err := os.MkdirAll(attachDir, 0o700); err != nil {
		t.Fatalf("mkdir attachDir: %v", err)
	}
	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil || start == "" {
		t.Fatalf("ProcStart(%d): err=%v start=%q", pid, err, start)
	}
	regs := ""
	for i, sid := range liveSIDs {
		if i > 0 {
			regs += ","
		}
		regs += fmt.Sprintf(`{"host_pid":%d,"proc_start":%q,"session_id":%q,"seq":%d}`, pid, start, sid, i+1)
	}
	doc := fmt.Sprintf(`{"v":1,"seq":%d,"regs":[%s]}`, len(liveSIDs), regs)
	if err := os.WriteFile(filepath.Join(attachDir, "sessions.json"), []byte(doc), 0o600); err != nil {
		t.Fatalf("write sessions.json: %v", err)
	}
}

func TestDiscoverBoundTargetsAgyAutostartLiveSessionAndTieBreak(t *testing.T) {
	attachDir := filepath.Join(t.TempDir(), "attach")
	// sess_agy_new and sess_agy_z have live host sessions; sess_agy_ghost does NOT (C5).
	writeLiveTestSessionsJSON(t, attachDir, "sess_agy_new", "sess_agy_a", "sess_agy_z")
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 11,
  "sessions": {
    "sess_agy_old": {
      "instance_id": "ins_agy00001",
      "cell": "winpc-agy-old",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 1
    },
    "sess_agy_new": {
      "instance_id": "ins_agy00001",
      "cell": "winpc-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 4
    },
    "sess_agy_ghost": {
      "instance_id": "ins_ghost0009",
      "cell": "ghost-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 11
    },
    "sess_agy_a": {
      "instance_id": "ins_agy00002",
      "cell": "winpc-agy2-older-sid",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 5
    },
    "sess_agy_z": {
      "instance_id": "ins_agy00002",
      "cell": "winpc-agy2",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 5
    },
    "sess_legacy_no_flag": {
      "instance_id": "ins_leg00003",
      "cell": "legacy-agy",
      "harness": "agy-attach",
      "seq": 6
    },
    "sess_flag_false": {
      "instance_id": "ins_off00004",
      "cell": "disabled-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": false,
      "seq": 7
    },
    "sess_empty_harness": {
      "instance_id": "ins_cc000005",
      "cell": "desk-cc",
      "comes_back_after_restart": true,
      "seq": 2
    },
    "sess_opencode_excluded": {
      "instance_id": "ins_oc000006",
      "cell": "winpc-oc",
      "harness": "opencode",
      "comes_back_after_restart": true,
      "seq": 3
    },
    "sess_bad_harness": {
      "instance_id": "ins_bad00007",
      "cell": "evil",
      "harness": "unknown-shell",
      "comes_back_after_restart": true,
      "seq": 8
    },
    "sess_superseded_old": {
      "instance_id": "ins_sup00008",
      "cell": "superseded",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 2
    },
    "sess_superseded_new": {
      "instance_id": "ins_sup00008",
      "cell": "superseded",
      "harness": "agy-attach",
      "comes_back_after_restart": false,
      "seq": 9
    },
    "sess_bad_iid": {
      "instance_id": "../escape",
      "cell": "escape",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 10
    }
  }
}`)

	targets := DiscoverBoundTargets(attachDir)
	if len(targets) != 3 {
		t.Fatalf("expected 3 valid recoverable targets (2 agy-attach + 1 opencode), got %d: %+v", len(targets), targets)
	}
	// Sorted deterministically by InstanceID; equal seq tie-breaks by highest session_id (sess_agy_z > sess_agy_a).
	want := []struct {
		iid, name, harness string
	}{
		{"ins_agy00001", "winpc-agy", "agy-attach"},
		{"ins_agy00002", "winpc-agy2", "agy-attach"},
		{"ins_oc000006", "winpc-oc", "opencode"},
	}
	for i, w := range want {
		got := targets[i]
		if got.InstanceID != w.iid || got.CellName != w.name || got.Harness != w.harness || !got.Autostart || got.AttachDir != attachDir {
			t.Fatalf("target[%d] = %+v, want iid=%q name=%q harness=%q autostart=true attachDir=%q",
				i, got, w.iid, w.name, w.harness, attachDir)
		}
	}
}

func TestSupervisorRecoversBoundAgyAttachRespectingStoppedSentinel(t *testing.T) {
	attachDir := filepath.Join(t.TempDir(), "attach")
	writeLiveTestSessionsJSON(t, attachDir, "sess_agy_active", "sess_agy_stopped")
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 4,
  "sessions": {
    "sess_agy_active": {
      "instance_id": "ins_agyactive01",
      "cell": "winpc-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 1
    },
    "sess_agy_stopped": {
      "instance_id": "ins_agystop0003",
      "cell": "paused-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 2
    },
    "sess_legacy_stale": {
      "instance_id": "ins_stale000005",
      "cell": "stale-agy",
      "harness": "agy-attach",
      "seq": 3
    },
    "sess_agy_nolive": {
      "instance_id": "ins_nolive00006",
      "cell": "closed-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 4
    }
  }
}`)

	pd := ccattach.ProxyDirOf(attachDir, "ins_agystop0003")
	if err := os.MkdirAll(pd, 0o700); err != nil {
		t.Fatalf("mkdir proxy dir %s: %v", pd, err)
	}
	if err := os.WriteFile(filepath.Join(pd, "stopped"), []byte("1\n"), 0o600); err != nil {
		t.Fatalf("write stopped sentinel: %v", err)
	}

	targets := DiscoverBoundTargets(attachDir)
	if len(targets) != 2 {
		t.Fatalf("expected 2 discovered targets (legacy stale + dead-session agy excluded), got %d: %+v", len(targets), targets)
	}

	var mu sync.Mutex
	started := map[string]string{}
	running := map[string]bool{}
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	sup := NewSupervisor(SupervisorConfig{
		Targets: targets,
		Now:     func() time.Time { return now },
		Probe: ProbeFunc(func(_ context.Context, target Target) ProbeResult {
			mu.Lock()
			up := running[target.InstanceID]
			mu.Unlock()
			if up {
				return ProbeResult{LocalHealthy: true, WANOnline: true, MeshState: "up", Impl: "go"}
			}
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter: StartFunc(func(_ context.Context, target Target) error {
			mu.Lock()
			started[target.InstanceID] = target.Harness
			running[target.InstanceID] = true
			mu.Unlock()
			return nil
		}),
	})

	sup.Step(context.Background())

	mu.Lock()
	if started["ins_agyactive01"] != "agy-attach" {
		t.Fatalf("expected ins_agyactive01 started with harness agy-attach, got %q", started["ins_agyactive01"])
	}
	if _, wasStarted := started["ins_agystop0003"]; wasStarted {
		t.Fatal("explicitly stopped agy-attach cell must NEVER be restarted")
	}
	mu.Unlock()

	now = now.Add(5 * time.Second)
	sup.Step(context.Background())

	snap := sup.Snapshot()
	byID := map[string]TargetStatus{}
	for _, st := range snap.Targets {
		byID[st.InstanceID] = st
	}
	if byID["ins_agyactive01"].State != StatusHealthy || !byID["ins_agyactive01"].LocalHealthy {
		t.Fatalf("expected ins_agyactive01 healthy, got %+v", byID["ins_agyactive01"])
	}
	if byID["ins_agystop0003"].State != StatusStoppedByUser || byID["ins_agystop0003"].TotalRestarts != 0 {
		t.Fatalf("expected ins_agystop0003 stopped_by_user with 0 restarts, got %+v", byID["ins_agystop0003"])
	}

	// Clearing the stopped sentinel allows supervision to resume on the next step.
	if err := os.Remove(filepath.Join(pd, "stopped")); err != nil {
		t.Fatalf("remove stopped sentinel: %v", err)
	}
	now = now.Add(5 * time.Second)
	sup.Step(context.Background())
	mu.Lock()
	if started["ins_agystop0003"] != "agy-attach" {
		t.Fatalf("expected ins_agystop0003 to resume after sentinel removal, got %q", started["ins_agystop0003"])
	}
	mu.Unlock()
}

// C2: Dynamic re-discovery on every supervisor tick picks up off -> on AND on -> off
// immediately without restarting the orchestrator.
func TestSupervisorRediscoversOffToOnAndOnToOffEachTick(t *testing.T) {
	attachDir := filepath.Join(t.TempDir(), "attach")
	writeLiveTestSessionsJSON(t, attachDir, "s_agy")
	// Start with comes_back_after_restart=false (off).
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 1,
  "sessions": {
    "s_agy": {
      "instance_id": "ins_agytoggle001",
      "cell": "winpc-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": false,
      "seq": 1
    }
  }
}`)

	startCount := 0
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	sup := NewSupervisor(SupervisorConfig{
		Discover: func() []Target { return DiscoverBoundTargets(attachDir) },
		Now:      func() time.Time { return now },
		Probe: ProbeFunc(func(_ context.Context, _ Target) ProbeResult {
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter: StartFunc(func(_ context.Context, _ Target) error {
			startCount++
			return nil
		}),
	})

	// Tick 1: off -> nothing discovered or started.
	sup.Step(context.Background())
	if startCount != 0 {
		t.Fatalf("expected 0 starts when off, got %d", startCount)
	}

	// Toggle off -> on in bindings.json (as `a4sx cell autostart --as winpc-agy on` does).
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 1,
  "sessions": {
    "s_agy": {
      "instance_id": "ins_agytoggle001",
      "cell": "winpc-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 1
    }
  }
}`)

	// Tick 2: next tick dynamically discovers and starts it without restarting the supervisor!
	now = now.Add(5 * time.Second)
	sup.Step(context.Background())
	if startCount != 1 {
		t.Fatalf("C2 violation: expected 1 start after off -> on toggle, got %d", startCount)
	}
	snap := sup.Snapshot()
	if len(snap.Targets) != 1 || !snap.Targets[0].Autostart {
		t.Fatalf("expected snapshot target with Autostart=true, got %+v", snap.Targets)
	}

	// Toggle on -> off in bindings.json: next tick drops the target and does NOT restart it.
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 2,
  "sessions": {
    "s_agy": {
      "instance_id": "ins_agytoggle001",
      "cell": "winpc-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": false,
      "seq": 2
    }
  }
}`)
	now = now.Add(5 * time.Second)
	sup.Step(context.Background())
	if startCount != 1 {
		t.Fatalf("C2 violation: expected no additional start after on -> off toggle, got %d", startCount)
	}
	snapAfterOff := sup.Snapshot()
	if len(snapAfterOff.Targets) != 0 {
		t.Fatalf("expected removed binding dropped from snapshot targets, got %+v", snapAfterOff.Targets)
	}
}

// Blocker 1: Rebinding a cell from agy-attach to opencode MUST prevent spawning an agy-attach proxy.
func TestSupervisorDoesNotSpawnAgyAfterRebindToOpencode(t *testing.T) {
	attachDir := filepath.Join(t.TempDir(), "attach")
	writeLiveTestSessionsJSON(t, attachDir, "s_agy")
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 1,
  "sessions": {
    "s_agy": {
      "instance_id": "ins_rebind00001",
      "cell": "winpc-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 1
    }
  }
}`)

	targets := DiscoverBoundTargets(attachDir)
	if len(targets) != 1 {
		t.Fatalf("expected 1 agy-attach target, got %+v", targets)
	}

	// Cell is rebound to opencode before the supervisor tick runs.
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 2,
  "sessions": {
    "s_oc": {
      "instance_id": "ins_rebind00001",
      "cell": "winpc-agy",
      "harness": "unknown-harness",
      "comes_back_after_restart": true,
      "seq": 2
    }
  }
}`)
	if IsBoundTargetAutostartEnabled(targets[0]) {
		t.Fatal("Blocker 1 violation: IsBoundTargetAutostartEnabled returned true after rebind to opencode")
	}

	started := 0
	sup := NewSupervisor(SupervisorConfig{
		Targets: targets,
		Probe: ProbeFunc(func(_ context.Context, _ Target) ProbeResult {
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter: StartFunc(func(_ context.Context, _ Target) error {
			started++
			return nil
		}),
	})
	sup.Step(context.Background())
	if started != 0 {
		t.Fatalf("Blocker 1 violation: supervisor spawned agy-attach proxy after cell was rebound to opencode (starts=%d)", started)
	}
}

// C5: Returning ErrStartSkipped from Starter (e.g. session exited) MUST NOT count as a restart.
func TestSupervisorErrStartSkippedDoesNotCountRestart(t *testing.T) {
	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{{InstanceID: "ins_skip000001", Harness: "agy-attach", Autostart: true}},
		Probe: ProbeFunc(func(_ context.Context, _ Target) ProbeResult {
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter: StartFunc(func(_ context.Context, _ Target) error {
			return ErrStartSkipped
		}),
	})
	sup.Step(context.Background())
	snap := sup.Snapshot()
	if len(snap.Targets) != 1 || snap.Targets[0].TotalRestarts != 0 || snap.Targets[0].State != StatusIdle {
		t.Fatalf("C5 violation: ErrStartSkipped must not count restart or crash: %+v", snap.Targets)
	}
}

// Regression test for RC1 Reboot #3/#4 Finding 2: a host-manifest.json target must sync
// comes_back_after_restart from bindings.json on every tick (even before a live session
// registers) and stay tracked in the supervisor when toggled off.
func TestManifestTargetSyncsBindingsAutostartToggleWithoutRestart(t *testing.T) {
	attachDir := filepath.Join(t.TempDir(), "attach")
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 1,
  "sessions": {
    "s_agy": {
      "instance_id": "ins_manifest001",
      "cell": "winpc-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": false,
      "seq": 1
    }
  }
}`)

	startCount := 0
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	sup := NewSupervisor(SupervisorConfig{
		Targets: []Target{{
			InstanceID:   "ins_manifest001",
			CellName:     "winpc-agy",
			Harness:      "agy-attach",
			AttachDir:    attachDir,
			Autostart:    false,
			FromBindings: true,
			FromManifest: true,
		}},
		Discover: func() []Target { return DiscoverBoundTargets(attachDir) },
		Now:      func() time.Time { return now },
		Probe: ProbeFunc(func(_ context.Context, _ Target) ProbeResult {
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter: StartFunc(func(ctx context.Context, target Target) error {
			return DefaultStarter(ctx, target, HostRunOptions{
				StartHarnessFunc: func(_, _, _ string) { startCount++ },
			})
		}),
	})

	// Tick 1: comes_back_after_restart=false -> Autostart=false, 0 starts.
	sup.Step(context.Background())
	snap := sup.Snapshot()
	if len(snap.Targets) != 1 || snap.Targets[0].Autostart || startCount != 0 {
		t.Fatalf("tick 1: got targets=%+v starts=%d, want 1 target Autostart=false starts=0", snap.Targets, startCount)
	}

	// Flip off -> on in bindings.json BEFORE any live session exists in sessions.json (cold boot).
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 2,
  "sessions": {
    "s_agy": {
      "instance_id": "ins_manifest001",
      "cell": "winpc-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 2
    }
  }
}`)
	now = now.Add(5 * time.Second)
	sup.Step(context.Background())
	snap = sup.Snapshot()
	if len(snap.Targets) != 1 || !snap.Targets[0].Autostart {
		t.Fatalf("tick 2 (on, no live session): expected Autostart=true synced from bindings.json, got %+v", snap.Targets)
	}
	if startCount != 0 || snap.Targets[0].TotalRestarts != 0 {
		t.Fatalf("C5 violation: expected 0 starts without live session, got starts=%d target=%+v", startCount, snap.Targets[0])
	}

	// Now register a live Antigravity session -> next tick immediately starts the proxy.
	writeLiveTestSessionsJSON(t, attachDir, "s_agy")
	now = now.Add(5 * time.Second)
	sup.Step(context.Background())
	if startCount != 1 {
		t.Fatalf("tick 3 (on + live session): expected 1 start, got %d", startCount)
	}

	// Flip on -> off in bindings.json -> next tick sets Autostart=false and RETAINS the manifest target.
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 3,
  "sessions": {
    "s_agy": {
      "instance_id": "ins_manifest001",
      "cell": "winpc-agy",
      "harness": "agy-attach",
      "comes_back_after_restart": false,
      "seq": 3
    }
  }
}`)
	now = now.Add(5 * time.Second)
	sup.Step(context.Background())
	snap = sup.Snapshot()
	if len(snap.Targets) != 1 || snap.Targets[0].Autostart {
		t.Fatalf("tick 4 (off): expected manifest target retained with Autostart=false, got %+v", snap.Targets)
	}
	if startCount != 1 {
		t.Fatalf("tick 4 (off): expected no extra starts, got %d", startCount)
	}
}

func TestNormalizeBoundHarnessAndResolveProxyKindAllowlist(t *testing.T) {
	wantAllow := map[string]string{
		cli.AgyAttachHarness:     cli.AgyAttachHarness,
		cli.CellAttachHarness:    cli.CellAttachHarness,
		cli.ClaudeDesktopHarness: cli.MCPAttachHarness,
		cli.OpenCodeHarness:      cli.MCPAttachHarness,
		cli.CursorHarness:        cli.MCPAttachHarness,
		cli.CodexHarness:         cli.MCPAttachHarness,
		cli.ChatGPTHarness:       cli.MCPAttachHarness,
		cli.GrokHarness:          cli.MCPAttachHarness,
	}
	active := ActiveRecoveryHarnesses()
	if len(active) != len(wantAllow) {
		t.Fatalf("ActiveRecoveryHarnesses() = %v, want %d entries", active, len(wantAllow))
	}
	for _, h := range active {
		wantDefaultPK, ok := wantAllow[h]
		if !ok {
			t.Fatalf("unexpected harness %q in ActiveRecoveryHarnesses()", h)
		}
		gotH, okH := NormalizeBoundHarness("  " + h + " ")
		if !okH || gotH != h {
			t.Fatalf("NormalizeBoundHarness(%q) = (%q, %v), want (%q, true)", h, gotH, okH, h)
		}
		gotPK, okPK := ResolveBoundProxyKind(h, "")
		if !okPK || gotPK != wantDefaultPK {
			t.Fatalf("ResolveBoundProxyKind(%q, \"\") = (%q, %v), want (%q, true)", h, gotPK, okPK, wantDefaultPK)
		}
	}

	// Explicit proxy_kind="mcp-attach" and alias "mcp_attach" normalize cleanly for claude-desktop.
	for _, pkIn := range []string{cli.MCPAttachHarness, "mcp_attach"} {
		gotPK, ok := ResolveBoundProxyKind(cli.ClaudeDesktopHarness, pkIn)
		if !ok || gotPK != cli.MCPAttachHarness {
			t.Fatalf("ResolveBoundProxyKind(%q, %q) = (%q, %v), want (%q, true)", cli.ClaudeDesktopHarness, pkIn, gotPK, ok, cli.MCPAttachHarness)
		}
	}

	// Unknown / disallowed / not-yet-attachable A1-A4 harness names fail closed until their
	// explicit user-attach + stop-sentinel PRs land (symmetry invariant).
	for _, bad := range []string{
		"",
		"mcp-attach",
		"mcp_attach",
		"codex-attach",
		"grok-attach",
		"unknown-shell",
		"AGY-ATTACH",
		"../escape",
	} {
		if got, ok := NormalizeBoundHarness(bad); ok || got != "" {
			t.Fatalf("NormalizeBoundHarness(%q) = (%q, %v), want (\"\", false)", bad, got, ok)
		}
	}

	// Incompatible explicit proxy_kind fails closed.
	badPairs := [][2]string{
		{cli.AgyAttachHarness, cli.MCPAttachHarness},
		{cli.CellAttachHarness, cli.MCPAttachHarness},
		{cli.ClaudeDesktopHarness, cli.AgyAttachHarness},
	}
	for _, p := range badPairs {
		if gotPK, ok := ResolveBoundProxyKind(p[0], p[1]); ok || gotPK != "" {
			t.Fatalf("ResolveBoundProxyKind(%q, %q) = (%q, %v), want (\"\", false)", p[0], p[1], gotPK, ok)
		}
	}
}

// A5 Core / T7 Option A + Option (1) symmetry:
//   - Durable claude-desktop (mcp-attach) recovers at logon ONLY when comes_back_after_restart==true
//     and not stopped (without requiring a live host session in sessions.json).
//   - Push-attached agy-attach & claude-attach keep the C5 live-session gate.
//   - Upcoming A1-A4 harnesses (codex-cli, codex-desktop, grok-build, cursor) are NOT recovered
//     yet by DiscoverBoundTargets or DefaultStarter until their user-attach PRs land.
func TestDiscoverAndSuperviseT7OptionACrossHarnessRecovery(t *testing.T) {
	attachDir := filepath.Join(t.TempDir(), "attach")
	// Only s_agy_live, s_cc_live, s_codex_live, and s_grok_live have live host sessions.
	// Durable claude-desktop bindings intentionally have NO entries in sessions.json.
	writeLiveTestSessionsJSON(t, attachDir, "s_agy_live", "s_cc_live", "s_codex_live", "s_grok_live")
	writeTestBindingsJSON(t, attachDir, `{
  "v": 1,
  "seq": 13,
  "sessions": {
    "claude-desktop-ins_cd0001": {
      "instance_id": "ins_cd0001",
      "cell": "cd-on",
      "harness": "claude-desktop",
      "proxy_kind": "mcp-attach",
      "comes_back_after_restart": true,
      "seq": 1
    },
    "claude-desktop-ins_cddefault02": {
      "instance_id": "ins_cddefault02",
      "cell": "cd-default-pk",
      "harness": "claude-desktop",
      "comes_back_after_restart": true,
      "seq": 2
    },
    "claude-desktop-ins_cdoff0003": {
      "instance_id": "ins_cdoff0003",
      "cell": "cd-off",
      "harness": "claude-desktop",
      "proxy_kind": "mcp-attach",
      "comes_back_after_restart": false,
      "seq": 3
    },
    "claude-desktop-ins_cdomit0004": {
      "instance_id": "ins_cdomit0004",
      "cell": "cd-omitted",
      "harness": "claude-desktop",
      "proxy_kind": "mcp-attach",
      "seq": 4
    },
    "claude-desktop-ins_cdstopped05": {
      "instance_id": "ins_cdstopped05",
      "cell": "cd-stopped",
      "harness": "claude-desktop",
      "comes_back_after_restart": true,
      "seq": 5
    },
    "s_agy_live": {
      "instance_id": "ins_agylive06",
      "cell": "agy-live",
      "harness": "agy-attach",
      "comes_back_after_restart": true,
      "seq": 6
    },
    "s_cc_live": {
      "instance_id": "ins_cclive07",
      "cell": "cc-live",
      "harness": "claude-attach",
      "comes_back_after_restart": true,
      "seq": 7
    },
    "s_cc_dead": {
      "instance_id": "ins_ccdead08",
      "cell": "cc-dead",
      "harness": "claude-attach",
      "comes_back_after_restart": true,
      "seq": 8
    },
    "codex-desktop-ins_cxd0009": {
      "instance_id": "ins_cxd0009",
      "cell": "cxd-deferred",
      "harness": "codex-desktop",
      "proxy_kind": "mcp-attach",
      "comes_back_after_restart": true,
      "seq": 9
    },
    "cursor-ins_cur0010": {
      "instance_id": "ins_cur0010",
      "cell": "cur-deferred",
      "harness": "cursor",
      "proxy_kind": "mcp-attach",
      "comes_back_after_restart": true,
      "seq": 10
    },
    "s_codex_live": {
      "instance_id": "ins_cxc0011",
      "cell": "cxc-deferred",
      "harness": "codex-cli",
      "comes_back_after_restart": true,
      "seq": 11
    },
    "codex-cli-ins_cxp0012": {
      "instance_id": "ins_cxp0012",
      "cell": "cxp-deferred",
      "harness": "codex-cli",
      "proxy_kind": "mcp-attach",
      "comes_back_after_restart": true,
      "seq": 12
    },
    "s_grok_live": {
      "instance_id": "ins_gb0013",
      "cell": "gb-deferred",
      "harness": "grok-build",
      "comes_back_after_restart": true,
      "seq": 13
    }
  }
}`)

	// Mark ins_cdstopped05 with the `stopped` sentinel.
	stopDir := ccattach.ProxyDirOf(attachDir, "ins_cdstopped05")
	if err := os.MkdirAll(stopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stopDir, "stopped"), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	targets := DiscoverBoundTargets(attachDir)
	gotByID := map[string]Target{}
	for _, tgt := range targets {
		gotByID[tgt.InstanceID] = tgt
	}

	wantDiscovered := map[string][2]string{
		"ins_cd0001":      {cli.ClaudeDesktopHarness, cli.MCPAttachHarness},
		"ins_cddefault02": {cli.ClaudeDesktopHarness, cli.MCPAttachHarness},
		"ins_cdstopped05": {cli.ClaudeDesktopHarness, cli.MCPAttachHarness},
		"ins_agylive06":   {cli.AgyAttachHarness, cli.AgyAttachHarness},
		"ins_cclive07":    {cli.CellAttachHarness, cli.CellAttachHarness},
		"ins_cxd0009":     {cli.CodexHarness, cli.MCPAttachHarness},
		"ins_cur0010":     {cli.CursorHarness, cli.MCPAttachHarness},
		"ins_cxc0011":     {cli.CodexHarness, cli.MCPAttachHarness},
		"ins_cxp0012":     {cli.CodexHarness, cli.MCPAttachHarness},
		"ins_gb0013":      {cli.GrokHarness, cli.MCPAttachHarness},
	}
	if len(targets) != len(wantDiscovered) {
		t.Fatalf("DiscoverBoundTargets returned %d targets, want %d: %+v", len(targets), len(wantDiscovered), targets)
	}
	for iid, want := range wantDiscovered {
		got, ok := gotByID[iid]
		if !ok {
			t.Fatalf("missing expected discovered target %s", iid)
		}
		if got.Harness != want[0] || got.ProxyKind != want[1] || !got.Autostart {
			t.Fatalf("target %s = (harness=%q, proxy_kind=%q, autostart=%v), want (%q, %q, true)",
				iid, got.Harness, got.ProxyKind, got.Autostart, want[0], want[1])
		}
	}
	for _, excluded := range []string{
		"ins_cdoff0003", "ins_cdomit0004", "ins_ccdead08",
	} {
		if _, ok := gotByID[excluded]; ok {
			t.Fatalf("T7 Option A / C5 / Option(1) violation: %s must NOT be discovered", excluded)
		}
	}

	// Verify Supervisor + DefaultStarter spawns claude-desktop via StartMCPHarnessFunc with scrubbed env,
	// skips stopped ins_cdstopped05, and starts live push-attached agy-attach & claude-attach cells.
	t.Setenv("ANTHROPIC_API_KEY", "dummy-anthropic-key-for-scrub-test")
	t.Setenv("OPENAI_API_KEY", "dummy-openai-key-for-scrub-test")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "dummy-csrf-token-for-scrub-test")

	type mcpStartCall struct {
		kind    string
		display string
		env     []string
	}
	mcpStarted := map[string]mcpStartCall{}
	pushStarted := map[string]string{}

	sup := NewSupervisor(SupervisorConfig{
		Targets: targets,
		Probe: ProbeFunc(func(_ context.Context, _ Target) ProbeResult {
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter: StartFunc(func(ctx context.Context, target Target) error {
			return DefaultStarter(ctx, target, HostRunOptions{
				StartHarnessFunc: func(_, iid, harness string) {
					pushStarted[iid] = harness
				},
				StartMCPHarnessFunc: func(_, iid, harnessKind, harnessDisplay string, scrubbedEnv []string) {
					mcpStarted[iid] = mcpStartCall{kind: harnessKind, display: harnessDisplay, env: scrubbedEnv}
				},
			})
		}),
	})

	sup.Step(context.Background())

	for _, iid := range []string{"ins_cd0001", "ins_cddefault02"} {
		call, ok := mcpStarted[iid]
		if !ok {
			t.Fatalf("expected mcp-attach target %s started, got %+v", iid, mcpStarted)
		}
		if call.kind != cli.MCPAttachHarness || call.display != cli.ClaudeDesktopHarness {
			t.Fatalf("mcp start %s = (kind=%q, display=%q), want (%q, %q)", iid, call.kind, call.display, cli.MCPAttachHarness, cli.ClaudeDesktopHarness)
		}
		for _, kv := range call.env {
			k, _, _ := strings.Cut(kv, "=")
			switch strings.ToUpper(k) {
			case "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ANTIGRAVITY_CSRF_TOKEN":
				t.Fatalf("mcp start %s leaked secret env %q", iid, k)
			}
		}
	}
	if _, ok := mcpStarted["ins_cdstopped05"]; ok {
		t.Fatal("stopped mcp-attach target ins_cdstopped05 must NOT be started")
	}

	if pushStarted["ins_agylive06"] != cli.AgyAttachHarness ||
		pushStarted["ins_cclive07"] != cli.CellAttachHarness {
		t.Fatalf("unexpected push starts: %+v", pushStarted)
	}

	// Direct DefaultStarter call on a stopped mcp-attach target also returns ErrStartSkipped.
	directStarted := false
	err := DefaultStarter(context.Background(), gotByID["ins_cdstopped05"], HostRunOptions{
		StartMCPHarnessFunc: func(_, _, _, _ string, _ []string) { directStarted = true },
	})
	if err != ErrStartSkipped || directStarted {
		t.Fatalf("DefaultStarter on stopped mcp-attach target = (%v, started=%v), want (ErrStartSkipped, false)", err, directStarted)
	}

	// Negative test: DefaultStarter rejects unknown, un-normalized, or deferred A1-A4 harnesses.
	badTargets := []Target{
		{InstanceID: "ins_badh0001", Harness: "unknown-shell", ProxyKind: cli.MCPAttachHarness, AttachDir: attachDir},
		{InstanceID: "ins_badh0002", Harness: "unknown-shell", ProxyKind: "", AttachDir: attachDir},
		{InstanceID: "ins_badh0003", Harness: "", ProxyKind: cli.MCPAttachHarness, AttachDir: attachDir},
		{InstanceID: "ins_badh0004", Harness: "mcp-attach", ProxyKind: cli.MCPAttachHarness, AttachDir: attachDir},
		{InstanceID: "ins_badh0005", Harness: "unknown-harness", ProxyKind: "", AttachDir: attachDir},
		{InstanceID: "ins_badh0006", Harness: cli.ClaudeDesktopHarness, ProxyKind: cli.AgyAttachHarness, AttachDir: attachDir},
	}
	for _, bt := range badTargets {
		called := false
		err := DefaultStarter(context.Background(), bt, HostRunOptions{
			HasLiveSessionFunc:  func(Target) bool { return true },
			StartHarnessFunc:    func(_, _, _ string) { called = true },
			StartMCPHarnessFunc: func(_, _, _, _ string, _ []string) { called = true },
		})
		if err != ErrStartSkipped || called {
			t.Fatalf("DefaultStarter(%+v) = (%v, called=%v), want (ErrStartSkipped, false)", bt, err, called)
		}
	}
}
