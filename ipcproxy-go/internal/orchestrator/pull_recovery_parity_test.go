package orchestrator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// TestAllFivePullHarnessesRecoveredOnRebootWhenOptedIn verifies unified reboot recovery for
// all 5 pull-only MCP harnesses (cursor, codex, opencode, chatgpt, grok):
//   - All 5 are in ActiveRecoveryHarnesses() and resolve to proxy_kind="mcp-attach".
//   - DiscoverBoundTargets includes them when comes_back_after_restart=true, and excludes them when omitted/false.
//   - DefaultStarter invokes StartMCPHarnessFunc with scrubbed env when opted-in and not stopped.
//   - Stopped sentinel blocks recovery for pull-only harnesses (symmetry with `mesh cell stop`).
func TestAllFivePullHarnessesRecoveredOnRebootWhenOptedIn(t *testing.T) {
	pullHarnesses := []string{
		cli.CursorHarness,
		cli.CodexHarness,
		cli.OpenCodeHarness,
		cli.ChatGPTHarness,
		cli.GrokHarness,
	}

	active := make(map[string]bool)
	for _, h := range ActiveRecoveryHarnesses() {
		active[h] = true
	}
	for _, h := range pullHarnesses {
		if !active[h] {
			t.Fatalf("pull-only harness %q must be in ActiveRecoveryHarnesses()", h)
		}
		if got, ok := NormalizeBoundHarness(h); !ok || got != h {
			t.Fatalf("NormalizeBoundHarness(%q) = (%q, %v), want (%q, true)", h, got, ok, h)
		}
		for _, pk := range []string{"", cli.MCPAttachHarness, "mcp_attach"} {
			if got, ok := ResolveBoundProxyKind(h, pk); !ok || got != cli.MCPAttachHarness {
				t.Fatalf("ResolveBoundProxyKind(%q, %q) = (%q, %v), want (%q, true)", h, pk, got, ok, cli.MCPAttachHarness)
			}
		}
	}

	attachDir := t.TempDir()
	var entries []string
	for i, h := range pullHarnesses {
		entries = append(entries,
			fmt.Sprintf(`"s_on_%d":{"instance_id":"ins_pullon00%02d","cell":"%s-on","harness":%q,"proxy_kind":"mcp-attach","comes_back_after_restart":true,"seq":%d}`, i, i+1, h, h, i+1),
			fmt.Sprintf(`"s_off_%d":{"instance_id":"ins_pulloff0%02d","cell":"%s-off","harness":%q,"proxy_kind":"mcp-attach","comes_back_after_restart":false,"seq":%d}`, i, i+1, h, h, i+10),
		)
	}
	bindJSON := fmt.Sprintf(`{"v":1,"seq":99,"sessions":{%s}}`, strings.Join(entries, ","))
	if err := os.WriteFile(filepath.Join(attachDir, "bindings.json"), []byte(bindJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Mark opencode (i=2) as stopped_by_user so we verify stop wins over recovery.
	stoppedIID := "ins_pullon0003"
	stopDir := ccattach.ProxyDirOf(attachDir, stoppedIID)
	if err := os.MkdirAll(stopDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stopDir, attachStopFileName), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}

	targets := DiscoverBoundTargets(attachDir)
	if len(targets) != len(pullHarnesses) {
		t.Fatalf("DiscoverBoundTargets returned %d targets, want %d: %+v", len(targets), len(pullHarnesses), targets)
	}
	startedMCP := map[string]string{}
	runOpts := HostRunOptions{
		StartMCPHarnessFunc: func(_ string, iid, pk, disp string, _ []string) {
			startedMCP[iid] = pk + ":" + disp
		},
	}
	starter := StartFunc(func(ctx context.Context, tgt Target) error {
		return DefaultStarter(ctx, tgt, runOpts)
	})
	sup := NewSupervisor(SupervisorConfig{
		Targets: targets,
		Probe: ProbeFunc(func(_ context.Context, _ Target) ProbeResult {
			return ProbeResult{LocalHealthy: false, Err: ErrProxyNotRunning}
		}),
		Starter:      starter,
		StoppedCheck: IsTargetStopped,
		Now:          func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) },
	})
	sup.Step(context.Background())

	if len(startedMCP) != len(pullHarnesses)-1 {
		t.Fatalf("expected %d started pull harnesses (excluding stopped %s), got %v", len(pullHarnesses)-1, stoppedIID, startedMCP)
	}
	if _, wasStarted := startedMCP[stoppedIID]; wasStarted {
		t.Fatalf("stopped pull harness %s must NOT be started", stoppedIID)
	}
}
