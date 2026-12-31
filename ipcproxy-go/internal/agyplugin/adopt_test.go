package agyplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	adoptConvA = "1aa4bf1f-ec0f-4ed5-943e-5b407f6260a1"
	adoptConvB = "2bb4bf1f-ec0f-4ed5-943e-5b407f6260b2"
	adoptConvX = "3cc4bf1f-ec0f-4ed5-943e-5b407f6260c3"
	adoptIIDA  = "ins_AdoptCellA01"
	adoptIIDB  = "ins_AdoptCellB01"
)

func adoptWriteJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func adoptBinding(iid string, seq int, comesBack any) map[string]any {
	bd := map[string]any{"seq": seq, "instance_id": iid, "cell": "c-" + iid, "mesh_id": "msh_1", "harness": "agy-attach"}
	if comesBack != nil {
		bd["comes_back_after_restart"] = comesBack
	}
	return bd
}

// adoptRebootDir: bindings.json survives the reboot; sessions.json only holds registrations of the
// old (now dead) Antigravity host.
func adoptRebootDir(t *testing.T, sessions map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	adoptWriteJSON(t, filepath.Join(dir, "bindings.json"), map[string]any{"v": 1, "sessions": sessions})
	var regs []any
	seq := 1
	for sid := range sessions {
		regs = append(regs, map[string]any{"host_pid": 999999, "proc_start": "1", "session_id": sid, "seq": seq, "source": "startup", "fork": false})
		seq++
	}
	adoptWriteJSON(t, filepath.Join(dir, "sessions.json"), map[string]any{"v": 1, "seq": seq, "regs": regs})
	return dir
}

func otherLiveTestHost(t *testing.T) HostIdentity {
	t.Helper()
	pid := os.Getppid()
	start, err := pf.ProcStart(pid)
	if err != nil || start == "" || pid == os.Getpid() {
		t.Fatalf("cannot resolve distinct live second host pid=%d start=%q err=%v", pid, start, err)
	}
	return HostIdentity{PID: pid, Start: start}
}

func countingStarter(calls *atomic.Int32, got *sync.Map) *proxyStarter {
	return newProxyStarterWithRevive(proxyStartCooldown, func(_ context.Context, iid string) error {
		calls.Add(1)
		got.Store(iid, true)
		return nil
	})
}

// After a restart the new host has no registration: MCP startup adopts the one remembered comes-back
// binding as a restored mark and starts its proxy exactly once. Tools stay unbound and sessions.json
// and bindings.json are never written.
func TestAdoptOrphanedAgyBindingStartsProxyOnceAfterRestart(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	host := liveTestHost(t)
	sessBefore, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	bindBefore, _ := os.ReadFile(filepath.Join(dir, "bindings.json"))

	var calls atomic.Int32
	var got sync.Map
	reviveBoundAgyProxyOnStart(context.Background(), MCPOpts{AttachDir: dir, Host: host}, countingStarter(&calls, &got))
	if calls.Load() != 1 {
		t.Fatalf("proxy starts = %d, want 1", calls.Load())
	}
	if _, ok := got.Load(adoptIIDA); !ok {
		t.Fatal("started proxy is not the remembered cell")
	}
	sid, iid, ok := RestoredBindingForHost(dir, host)
	if !ok || sid != adoptConvA || iid != adoptIIDA {
		t.Fatalf("restored mark = (%q, %q, %v), want (%q, %q, true)", sid, iid, ok, adoptConvA, adoptIIDA)
	}
	if _, _, bound := resolveHostBinding(dir, host); bound {
		t.Fatal("a restored mark must never give tools an identity")
	}
	sessAfter, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	bindAfter, _ := os.ReadFile(filepath.Join(dir, "bindings.json"))
	if !bytes.Equal(sessBefore, sessAfter) || !bytes.Equal(bindBefore, bindAfter) {
		t.Fatal("adoption mutated sessions.json or bindings.json")
	}
	// Idempotent: a second adoption by the same host keeps the one mark.
	if adopted, again, err := AdoptOrphanedAgyBinding(dir, host); err != nil || !adopted || again != adoptIIDA {
		t.Fatalf("second adoption = (%v, %q, %v)", adopted, again, err)
	}
	if marks := readRestoredMarks(dir); len(marks) != 1 {
		t.Fatalf("restored marks = %d, want 1", len(marks))
	}
}

func TestAdoptOrphanedAgyBindingRefusals(t *testing.T) {
	host := liveTestHost(t)
	for _, tc := range []struct {
		name     string
		sessions map[string]any
		prep     func(t *testing.T, dir string)
	}{
		{name: "comes_back_false", sessions: map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, false)}},
		{name: "comes_back_missing", sessions: map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, nil)}},
		{name: "comes_back_not_bool", sessions: map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, "true")}},
		{name: "claude_attach_binding", sessions: map[string]any{adoptConvA: func() map[string]any {
			bd := adoptBinding(adoptIIDA, 3, true)
			bd["harness"] = "claude-attach"
			return bd
		}()}},
		{name: "stopped_cell", sessions: map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)},
			prep: func(t *testing.T, dir string) {
				stopPath := filepath.Join(ccattach.ProxyDirOf(dir, adoptIIDA), "stopped")
				if err := os.MkdirAll(filepath.Dir(stopPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(stopPath, []byte("{}\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if !ccattach.StoppedInDir(dir, adoptIIDA) {
					t.Fatal("stop mark not seen")
				}
			}},
		{name: "live_other_host_holds_cell", sessions: map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)},
			prep: func(t *testing.T, dir string) {
				if !RegisterSession(dir, otherLiveTestHost(t), adoptConvA, "/tmp/o", "startup", false) {
					t.Fatal("other host RegisterSession failed")
				}
			}},
		{name: "live_other_host_restored_it", sessions: map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)},
			prep: func(t *testing.T, dir string) {
				if adopted, _, err := AdoptOrphanedAgyBinding(dir, otherLiveTestHost(t)); !adopted || err != nil {
					t.Fatalf("other host adoption failed: %v %v", adopted, err)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := adoptRebootDir(t, tc.sessions)
			if tc.prep != nil {
				tc.prep(t, dir)
			}
			var calls atomic.Int32
			var got sync.Map
			reviveBoundAgyProxyOnStart(context.Background(), MCPOpts{AttachDir: dir, Host: host}, countingStarter(&calls, &got))
			if calls.Load() != 0 {
				t.Fatalf("proxy starts = %d, want 0", calls.Load())
			}
			if _, _, ok := RestoredBindingForHost(dir, host); ok {
				t.Fatal("host adopted a cell it must not adopt")
			}
		})
	}
}

// An unrelated chat X opened first after the restart: its SessionStart never creates a restored mark,
// MCP startup still adopts the remembered binding, and X's tools stay unbound.
func TestAdoptUnrelatedChatFirstStaysUnbound(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	host := liveTestHost(t)
	var starts atomic.Int32
	oldStart := StartProxyFunc
	StartProxyFunc = func(string, string) { starts.Add(1) }
	t.Cleanup(func() { StartProxyFunc = oldStart })

	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+adoptConvX+`"}`)); rc != 0 {
		t.Fatalf("RunSessionStart rc=%d", rc)
	}
	if _, err := os.Lstat(filepath.Join(dir, RestoredFile)); err == nil {
		t.Fatal("SessionStart of an unrelated conversation created a restored mark")
	}
	if starts.Load() != 0 {
		t.Fatalf("SessionStart of an unrelated conversation started %d proxies", starts.Load())
	}
	var calls atomic.Int32
	var got sync.Map
	reviveBoundAgyProxyOnStart(context.Background(), MCPOpts{AttachDir: dir, Host: host}, countingStarter(&calls, &got))
	if calls.Load() != 1 {
		t.Fatalf("proxy starts = %d, want 1", calls.Load())
	}
	if sid, _, ok := RestoredBindingForHost(dir, host); !ok || sid != adoptConvA {
		t.Fatalf("restored mark sid=%q ok=%v, want %q", sid, ok, adoptConvA)
	}
	if _, _, bound := resolveHostBinding(dir, host); bound {
		t.Fatal("unrelated chat X became bound to the restored cell")
	}
	// X opened again after the adoption: still unbound, mark still points at the old conversation.
	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+adoptConvX+`","source":"resume"}`)); rc != 0 {
		t.Fatalf("RunSessionStart rc=%d", rc)
	}
	if _, _, bound := resolveHostBinding(dir, host); bound {
		t.Fatal("unrelated chat X became bound after adoption")
	}
	if sid, _, ok := RestoredBindingForHost(dir, host); !ok || sid != adoptConvA {
		t.Fatalf("restored mark lost after unrelated SessionStart: sid=%q ok=%v", sid, ok)
	}
	// A real SessionStart of the remembered conversation is the normal bound path.
	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+adoptConvA+`","source":"resume"}`)); rc != 0 {
		t.Fatalf("RunSessionStart rc=%d", rc)
	}
	if sid, _, bound := resolveHostBinding(dir, host); !bound || sid != adoptConvA {
		t.Fatalf("remembered conversation SessionStart: sid=%q bound=%v", sid, bound)
	}
}

// Two hosts starting at the same time: exactly one adopts and exactly one proxy start happens.
func TestAdoptConcurrentStartsExactlyOneProxy(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	hosts := []HostIdentity{liveTestHost(t), otherLiveTestHost(t)}
	var calls atomic.Int32
	var got sync.Map
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(h HostIdentity) {
			defer wg.Done()
			reviveBoundAgyProxyOnStart(context.Background(), MCPOpts{AttachDir: dir, Host: h}, countingStarter(&calls, &got))
		}(h)
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("proxy starts = %d, want exactly 1", calls.Load())
	}
	adopters := 0
	for _, h := range hosts {
		if _, _, ok := RestoredBindingForHost(dir, h); ok {
			adopters++
		}
	}
	if adopters != 1 {
		t.Fatalf("adopting hosts = %d, want 1", adopters)
	}
}

// A restored mark is ignored once the cell is bound to another conversation or the host is gone.
func TestRestoredMarkInvalidatedByRebindOrDeadHost(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	host := liveTestHost(t)
	if adopted, _, err := AdoptOrphanedAgyBinding(dir, host); !adopted || err != nil {
		t.Fatalf("adoption failed: %v %v", adopted, err)
	}
	if _, _, ok := RestoredBindingForHost(dir, HostIdentity{PID: 999999, Start: "1"}); ok {
		t.Fatal("dead host has a restored binding")
	}
	adoptWriteJSON(t, filepath.Join(dir, "bindings.json"), map[string]any{"v": 1, "sessions": map[string]any{
		adoptConvA: adoptBinding(adoptIIDA, 3, true), adoptConvB: adoptBinding(adoptIIDA, 9, true)}})
	if _, _, ok := RestoredBindingForHost(dir, host); ok {
		t.Fatal("restored mark survived a rebind of the cell to another conversation")
	}
}

// Finding 2: Window H holds bound chat A and then opens/registers unrelated chat X; Window N starts
// -> AdoptOrphanedAgyBinding MUST refuse adoption while H is still alive.
func TestAdoptRefusedWhenOtherLiveHostRegisteredBoundChatThenUnrelatedChat(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	hostH := otherLiveTestHost(t)
	hostN := liveTestHost(t)
	if !RegisterSession(dir, hostH, adoptConvA, "", "startup", false) {
		t.Fatal("failed to register bound chat A on host H")
	}
	if !RegisterSession(dir, hostH, adoptConvX, "", "startup", false) {
		t.Fatal("failed to register unrelated chat X on host H")
	}
	if reg := newestHostReg(dir, hostH); reg == nil || reg.sid != adoptConvX {
		t.Fatalf("expected host H newest reg to be unrelated chat X, got %+v", reg)
	}
	if adopted, iid, err := AdoptOrphanedAgyBinding(dir, hostN); err != nil || adopted || iid != "" {
		t.Fatalf("AdoptOrphanedAgyBinding adopted while live holder H still had bound chat A: adopted=%v iid=%q err=%v", adopted, iid, err)
	}
	if _, _, ok := RestoredBindingForHost(dir, hostN); ok {
		t.Fatal("window N received a restored mark while live holder H still holds the cell")
	}
}
