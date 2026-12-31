package ccplugin

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Every start of a session forgets its recorded permission mode; the hook after a tool call records it again in the
// middle of the turn, from what Claude Code says then. A compaction is no start: the same process goes on with the same
// session. In another process, or for a session this process didn't have last, it forgets the mode like any start.
func TestModeIsForgottenAtAStartAndRecordedInTheTurn(t *testing.T) {
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Skipf("no process start time here: %v", err)
	}
	orig := findHostFunc
	t.Cleanup(func() { findHostFunc = orig })
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	d, err := EnsureAttachDir()
	if err != nil {
		t.Fatal(err)
	}
	findHostFunc = func() (HostIdentity, bool) { return HostIdentity{PID: os.Getpid(), Start: start}, true }
	f := filepath.Join(d, modesDirName, "s-1.json")
	hook := func(event, mode string, kv ...string) {
		in := map[string]any{"session_id": "s-1", "hook_event_name": event, "permission_mode": mode}
		for i := 0; i < len(kv); i += 2 {
			in[kv[i]] = kv[i+1]
		}
		runHookMode(in)
	}
	is := func(mode string) {
		t.Helper()
		b, _ := os.ReadFile(f)
		want := ""
		if mode != "" {
			want = `{"v": 1, "perm_mode": "` + mode + `", "session_id": "s-1"}`
		}
		if string(b) != want {
			t.Fatalf("mode file = %q, want %q", b, want)
		}
	}
	hook("UserPromptSubmit", "default")
	runHookStart(map[string]any{"session_id": "s-1", "source": "compact"}, io.Discard) // not known to be this process's
	is("")
	hook("UserPromptSubmit", "default")
	runHookStart(map[string]any{"session_id": "s-1", "source": "compact"}, io.Discard)
	is("default")
	hook("PostToolUse", "plan") // changed after it: recorded as ever
	is("plan")
	findHostFunc = func() (HostIdentity, bool) { return HostIdentity{PID: os.Getpid(), Start: start + "0"}, true }
	runHookStart(map[string]any{"session_id": "s-1", "source": "compact"}, io.Discard) // the same number, another process
	is("")
	findHostFunc = func() (HostIdentity, bool) { return HostIdentity{PID: os.Getpid(), Start: start}, true }
	runHookStart(map[string]any{"session_id": "s-2", "source": "startup"}, io.Discard)
	hook("UserPromptSubmit", "default")
	runHookStart(map[string]any{"session_id": "s-1", "source": "compact"}, io.Discard) // another session came between
	is("")
	for _, source := range []string{"startup", "resume", "clear"} {
		hook("UserPromptSubmit", "default")
		is("default")
		runHookStart(map[string]any{"session_id": "s-1", "source": source}, io.Discard)
		is("")
		hook("PostToolUse", "bypassPermissions", "agent_id", "a1") // a subagent's own mode
		is("")
		hook("PostToolUse", "acceptEdits")
		is("acceptEdits")
	}
	// unchanged: not written again; changed or damaged by another program: written
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(f, old, old); err != nil {
		t.Fatal(err)
	}
	hook("PostToolUse", "acceptEdits")
	if fi, err := os.Stat(f); err != nil || !fi.ModTime().Equal(old) {
		t.Fatalf("an unchanged mode was written again: %v", err)
	}
	hook("PostToolUse", "plan")
	is("plan")
	for _, damaged := range []string{"", "{broken", `{"v": 1, "perm_mode": "plan", "session_id": "s-2"}`} {
		if err := os.WriteFile(f, []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		hook("PostToolUse", "plan")
		is("plan")
	}
}
