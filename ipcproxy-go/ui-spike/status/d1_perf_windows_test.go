//go:build windows

package status

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

func TestWinWatchdogCacheHitsAndInvalidation(t *testing.T) {
	orig := queryOSWatchdogRawFn
	t.Cleanup(func() {
		queryOSWatchdogRawFn = orig
		InvalidateWatchdogCache()
	})
	InvalidateWatchdogCache()

	var calls atomic.Int64
	ret := WatchdogStatus{Enabled: true, Supported: true, TaskName: `\a4sx\host-watchdog-0123456789ab`}
	queryOSWatchdogRawFn = func(context.Context) WatchdogStatus {
		calls.Add(1)
		return ret
	}

	got1 := queryOSWatchdog(context.Background())
	got2 := queryOSWatchdog(context.Background())
	if calls.Load() != 1 || got1 != ret || got2 != ret {
		t.Fatalf("expected 1 OS query and cached result; calls=%d got1=%+v got2=%+v", calls.Load(), got1, got2)
	}

	InvalidateWatchdogCache()
	ret = WatchdogStatus{Enabled: false, Supported: true, TaskName: `\a4sx\host-watchdog-0123456789ab`}
	got3 := queryOSWatchdog(context.Background())
	if calls.Load() != 2 || got3 != ret {
		t.Fatalf("expected re-query after invalidate; calls=%d got3=%+v", calls.Load(), got3)
	}

	// Errors must not be cached.
	InvalidateWatchdogCache()
	ret = WatchdogStatus{Supported: true, Error: "access denied"}
	_ = queryOSWatchdog(context.Background())
	_ = queryOSWatchdog(context.Background())
	if calls.Load() != 4 {
		t.Fatalf("expected error responses not to be cached (calls=%d, want 4)", calls.Load())
	}
}

func TestOpenAgainSnapshotReusesProcessEnumeration(t *testing.T) {
	w := newOAWorld(t)
	var sessCalls, procCalls, winCalls int
	origSess := w.session
	origProcs := w.processes
	origWins := w.windows
	w.session = func() (wtsSession, error) { sessCalls++; return origSess() }
	w.processes = func(id uint32) ([]sessionProcess, error) { procCalls++; return origProcs(id) }
	w.windows = func() []visibleWindow { winCalls++; return origWins() }
	w.proc(ownerMe, `AnthropicClaude\app-1.2.3\claude.exe`)
	w.proc(ownerMe, `Programs\Antigravity\Antigravity.exe`)
	w.wins = []visibleWindow{{pid: 100}}

	snap := w.Snapshot()
	if got := w.LookWithSnapshot(oaClaude, snap); got.State != openagain.Running || !got.Window {
		t.Fatalf("claude: got %+v", got)
	}
	if got := w.LookWithSnapshot(oaAntigravity, snap); got.State != openagain.Running {
		t.Fatalf("antigravity: got %+v", got)
	}
	if got := w.LookWithSnapshot(cli.CursorHarness, snap); got.State != openagain.Missing {
		t.Fatalf("cursor: got %+v", got)
	}
	if got := w.LookWithSnapshot(cli.ChatGPTHarness, snap); got.State != openagain.Missing {
		t.Fatalf("chatgpt: got %+v", got)
	}

	if sessCalls != 1 || procCalls != 1 || winCalls != 1 {
		t.Fatalf("expected 1 session/process/window call across 4 programs; got sess=%d proc=%d win=%d",
			sessCalls, procCalls, winCalls)
	}
}
