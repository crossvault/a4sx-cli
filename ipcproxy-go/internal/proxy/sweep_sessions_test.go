package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
)

func TestSweepDeadSessionsKeyOwnLiveProcStartSurvivesStaleJSON(t *testing.T) {
	dir := t.TempDir()
	pid := 6001
	pidStr := strconv.Itoa(pid)

	oldProcStart, oldWinAlive := procStartFn, winPidAliveFn
	t.Cleanup(func() {
		procStartFn, winPidAliveFn = oldProcStart, oldWinAlive
	})
	procStartFn = func(p int) (string, error) {
		if p == pid {
			return "999", nil
		}
		return "", syscall.ESRCH
	}
	winPidAliveFn = func(p int) bool { return false }

	writeJSON := func(name string, v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	staleJSON := writeJSON(pidStr+".json", map[string]any{
		"pid": pid, "name": "peer", "cwd": ccproto.MirrorCwd + "/peer", "procStart": "111",
	})
	liveKey := writeJSON(pidStr+".live9999.key", map[string]any{
		"peerToken": "t-live", "procStartFt": "999",
	})
	legacyKey := writeJSON(pidStr+".old0000.key", map[string]any{
		"peerToken": "t-old",
	})

	removed := sweepDeadSessions(dir)
	remSet := map[string]bool{}
	for _, r := range removed {
		remSet[r] = true
	}
	if !remSet[pidStr+".json"] {
		t.Fatalf("expected stale %s.json removed, got %v", pidStr, removed)
	}
	if !remSet[pidStr+".old0000.key"] {
		t.Fatalf("expected legacy %s.old0000.key removed, got %v", pidStr, removed)
	}
	if remSet[pidStr+".live9999.key"] {
		t.Fatalf("live key %s.live9999.key must survive stale json, got %v", pidStr, removed)
	}
	if _, err := os.Stat(staleJSON); !os.IsNotExist(err) {
		t.Fatalf("stale json still exists")
	}
	if _, err := os.Stat(legacyKey); !os.IsNotExist(err) {
		t.Fatalf("legacy key still exists")
	}
	if _, err := os.Stat(liveKey); err != nil {
		t.Fatalf("live key should exist: %v", err)
	}
}

func TestSessionEntryDeadAccessDeniedCountsAsAlive(t *testing.T) {
	oldProcStart, oldWinAlive := procStartFn, winPidAliveFn
	t.Cleanup(func() {
		procStartFn, winPidAliveFn = oldProcStart, oldWinAlive
	})

	// Case 1: ProcStart returns EACCES -> treated as alive (not dead).
	procStartFn = func(p int) (string, error) { return "", syscall.EACCES }
	winPidAliveFn = func(p int) bool { return false }
	if sessionEntryDead(7001, "12345") {
		t.Fatal("EACCES must count as alive (sessionEntryDead == false)")
	}

	// Case 2: On Windows, ProcStart returns ERROR_NOT_FOUND when OpenProcess hit ERROR_ACCESS_DENIED;
	// winPidAliveFn returning true treats the process as alive (not dead).
	procStartFn = func(p int) (string, error) { return "", syscall.ESRCH }
	winPidAliveFn = func(p int) bool { return p == 7002 }
	if sessionEntryDead(7002, "12345") {
		t.Fatal("winPidAliveFn == true (ERROR_ACCESS_DENIED) must count as alive")
	}
	if !sessionEntryDead(7003, "12345") {
		t.Fatal("genuinely dead pid must return sessionEntryDead == true")
	}
}
