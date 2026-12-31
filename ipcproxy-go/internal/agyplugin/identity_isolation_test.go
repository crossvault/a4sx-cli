package agyplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
)

// TestAdversarialForkAndSubagentRejection covers child/subagent turns,
// forked conversations (same sid or same workspace), and concurrent SessionStart(fork)/PreInvocation races.
func TestAdversarialForkAndSubagentRejection(t *testing.T) {
	t.Setenv(EnvAgyConversationID, "")

	const (
		iidA       = "ins_IsoForkCellA01"
		convParent = "aaaa1111-ec0f-4ed5-943e-5b407f6260a1"
		convChild  = "bbbb2222-ec0f-4ed5-943e-5b407f6260b2"
		convSib    = "cccc3333-ec0f-4ed5-943e-5b407f6260c3"
		sharedCWD  = "/workspace/shared-project"
	)

	t.Run("subagent_preinvocation_and_sessionstart_all_casings", func(t *testing.T) {
		dir := adoptRebootDir(t, map[string]any{convParent: adoptBinding(iidA, 3, true)})
		host := liveTestHost(t)
		starts := preInvocationStarts(t)

		if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+convParent+`","cwd":"`+sharedCWD+`"}`)); rc != 0 {
			t.Fatalf("parent SessionStart rc=%d", rc)
		}
		startsBefore := starts.Load()
		beforeSess, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))

		subPayloads := []string{
			`{"conversationId":"` + convChild + `","rootConversationId":"` + convParent + `","cwd":"` + sharedCWD + `"}`,
			`{"conversation_id":"` + convChild + `","root_conversation_id":"` + convParent + `","cwd":"` + sharedCWD + `"}`,
			`{"conversation_id":"` + convChild + `","rootConversationId":"` + convParent + `","cwd":"` + sharedCWD + `"}`,
			`{"session_id":"` + convChild + `","rootSessionId":"` + convParent + `","cwd":"` + sharedCWD + `"}`,
			`{"sessionId":"` + convChild + `","root_session_id":"` + convParent + `","cwd":"` + sharedCWD + `"}`,
		}
		for i, p := range subPayloads {
			if rc := RunPreInvocation(dir, host, strings.NewReader(p)); rc != 0 {
				t.Fatalf("subagent PreInvocation[%d] rc=%d", i, rc)
			}
			if rc := RunSessionStart(dir, host, strings.NewReader(p)); rc != 0 {
				t.Fatalf("subagent SessionStart[%d] rc=%d", i, rc)
			}
		}

		afterSess, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
		if !bytes.Equal(beforeSess, afterSess) {
			t.Fatalf("subagent hooks mutated sessions.json:\nbefore=%s\nafter=%s", beforeSess, afterSess)
		}
		if starts.Load() != startsBefore {
			t.Fatalf("subagent hooks triggered proxy starts: before=%d after=%d", startsBefore, starts.Load())
		}
		if hostSessionReg(dir, host, convChild) != nil {
			t.Fatal("subagent conversation was registered in sessions.json")
		}
		if _, bound := resolveSessionBinding(dir, host, convChild); bound {
			t.Fatal("subagent conversation became bound to parent cell")
		}
		if sid, bd, bound := resolveHostBinding(dir, host); !bound || sid != convParent || bd["instance_id"] != iidA {
			t.Fatalf("parent binding damaged by subagent hooks: sid=%q bd=%v bound=%v", sid, bd, bound)
		}
	})

	t.Run("same_workspace_new_sid_never_inherits_cell", func(t *testing.T) {
		dir := adoptRebootDir(t, map[string]any{convParent: adoptBinding(iidA, 3, true)})
		host := liveTestHost(t)
		starts := preInvocationStarts(t)

		if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+convParent+`","cwd":"`+sharedCWD+`"}`)); rc != 0 {
			t.Fatalf("parent SessionStart rc=%d", rc)
		}
		startsBefore := starts.Load()

		// Brand new conversation in the exact same workspace cwd.
		if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+convSib+`","cwd":"`+sharedCWD+`"}`)); rc != 0 {
			t.Fatalf("sibling SessionStart rc=%d", rc)
		}
		if rc := RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+convSib+`","rootConversationId":"`+convSib+`","cwd":"`+sharedCWD+`"}`)); rc != 0 {
			t.Fatalf("sibling PreInvocation rc=%d", rc)
		}
		if starts.Load() != startsBefore {
			t.Fatalf("unbound sibling in same workspace started proxy: before=%d after=%d", startsBefore, starts.Load())
		}
		if _, bound := resolveSessionBinding(dir, host, convSib); bound {
			t.Fatal("new conversation in same workspace inherited parent binding")
		}
		if bd, bound := resolveSessionBinding(dir, host, convParent); !bound || bd["instance_id"] != iidA {
			t.Fatalf("parent binding lost after sibling opened in same workspace: bd=%v bound=%v", bd, bound)
		}

		// MCP target resolution with explicit sibling conversation_id must stay unbound.
		sid, bd, bound, errCode, _ := resolveMCPTarget(MCPOpts{AttachDir: dir, Host: host}, map[string]any{"conversation_id": convSib}, nil)
		if errCode != "" || bound || bd != nil || sid != convSib {
			t.Fatalf("resolveMCPTarget(sibling) = (%q, %v, %v, %q), want unbound", sid, bd, bound, errCode)
		}
	})

	t.Run("preinvocation_fork_payload_stays_unbound", func(t *testing.T) {
		dir := adoptRebootDir(t, map[string]any{convParent: adoptBinding(iidA, 3, true)})
		host := liveTestHost(t)
		starts := preInvocationStarts(t)

		if rc := RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+convParent+`","source":"fork","cwd":"`+sharedCWD+`"}`)); rc != 0 {
			t.Fatalf("fork PreInvocation rc=%d", rc)
		}
		if reg := hostSessionReg(dir, host, convParent); reg == nil || !reg.fork {
			t.Fatalf("expected fork=true registration from fork PreInvocation, got %+v", reg)
		}
		if _, bound := resolveSessionBinding(dir, host, convParent); bound {
			t.Fatal("fork PreInvocation became bound to parent cell")
		}
		if starts.Load() != 0 {
			t.Fatalf("fork PreInvocation started %d proxies, want 0", starts.Load())
		}
	})

	t.Run("concurrent_fork_and_preinvocation_race_never_clears_fork_flag", func(t *testing.T) {
		// Deterministically ensure that once SessionStart(source="fork") registers fork=true,
		// concurrent PreInvocation goroutines can NEVER overwrite fork=true with fork=false.
		for iter := 0; iter < 15; iter++ {
			dir := adoptRebootDir(t, map[string]any{convParent: adoptBinding(iidA, 3, true)})
			host := liveTestHost(t)
			starts := preInvocationStarts(t)

			// Seed fork registration and immediately hammer with concurrent PreInvocation + SessionStart(fork).
			if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+convParent+`","source":"fork","cwd":"`+sharedCWD+`"}`)); rc != 0 {
				t.Fatalf("iter %d: SessionStart(fork) rc=%d", iter, rc)
			}
			var wg sync.WaitGroup
			startGate := make(chan struct{})
			for g := 0; g < 8; g++ {
				wg.Add(1)
				go func(id int) {
					defer wg.Done()
					<-startGate
					if id%3 == 0 {
						_ = RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+convParent+`","source":"fork","cwd":"`+sharedCWD+`"}`))
					} else {
						_ = RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+convParent+`","rootConversationId":"`+convParent+`","cwd":"`+sharedCWD+`"}`))
					}
				}(g)
			}
			close(startGate)
			wg.Wait()

			reg := hostSessionReg(dir, host, convParent)
			if reg == nil || !reg.fork {
				t.Fatalf("iter %d: fork flag lost under concurrent PreInvocation race: %+v", iter, reg)
			}
			if _, bound := resolveSessionBinding(dir, host, convParent); bound {
				t.Fatalf("iter %d: forked chat stole parent binding under concurrent race", iter)
			}
			if starts.Load() != 0 {
				t.Fatalf("iter %d: forked chat started %d proxies, want 0", iter, starts.Load())
			}
		}
	})
}

// TestAdversarialLiveHolderProtection proves that while a bound chat's holder/proxy is alive,
// neither a second live host nor an unrelated chat on the same host can overwrite or hijack
// the cell binding via SessionStart, PreInvocation, AdoptOrphanedAgyBindings, or explicit bind.
func TestAdversarialLiveHolderProtection(t *testing.T) {
	t.Setenv(EnvAgyConversationID, "")

	const (
		iidA         = "ins_IsoLiveHoldA01"
		convA        = "1111dead-ec0f-4ed5-943e-5b407f6260a1"
		convIntruder = "2222dead-ec0f-4ed5-943e-5b407f6260b2"
	)

	dir := t.TempDir()
	host1 := liveTestHost(t)
	host2 := otherLiveTestHost(t)

	// Host 1 holds bound cell iidA (convA) with a live mock proxy.
	if !RegisterSession(dir, host1, convA, "/workspace/a", "startup", false) {
		t.Fatal("RegisterSession host1 convA failed")
	}
	adoptWriteJSON(t, filepath.Join(dir, "bindings.json"), map[string]any{
		"v":   1,
		"seq": 5,
		"sessions": map[string]any{
			convA: adoptBinding(iidA, 5, true),
		},
	})
	_, callsA, muA := startMockAgyCellServer(t, dir, iidA, "cella")

	starts := preInvocationStarts(t)

	// 1. Second live host firing SessionStart & PreInvocation for convA must be refused.
	if rc := RunSessionStart(dir, host2, strings.NewReader(`{"conversation_id":"`+convA+`","cwd":"/workspace/a"}`)); rc != 0 {
		t.Fatalf("host2 SessionStart rc=%d", rc)
	}
	if rc := RunPreInvocation(dir, host2, strings.NewReader(`{"conversationId":"`+convA+`","rootConversationId":"`+convA+`"}`)); rc != 0 {
		t.Fatalf("host2 PreInvocation rc=%d", rc)
	}
	if hostSessionReg(dir, host2, convA) != nil {
		t.Fatal("host2 hijacked convA registration while host1 is alive")
	}
	if _, bound := resolveSessionBinding(dir, host2, convA); bound {
		t.Fatal("host2 became bound to iidA while host1 is alive")
	}
	if starts.Load() != 0 {
		t.Fatalf("host2 hijack attempts started %d proxies, want 0", starts.Load())
	}

	// 2. Host 2 explicit/latest bind without force must fail with ErrCellAlreadyBound.
	if _, _, err := RegisterSessionForLatestBoundWithUndo(dir, host2, iidA, "/workspace/a", "attach"); !errors.Is(err, ErrCellAlreadyBound) {
		t.Fatalf("RegisterSessionForLatestBoundWithUndo err=%v, want ErrCellAlreadyBound", err)
	}
	if _, _, err := RegisterSessionForExplicitBindWithUndo(dir, host2, iidA, convIntruder, "/workspace/a", "attach", false); !errors.Is(err, ErrCellAlreadyBound) {
		t.Fatalf("RegisterSessionForExplicitBindWithUndo(force=false) err=%v, want ErrCellAlreadyBound", err)
	}

	// 3. Same-host intruder chat fires SessionStart & PreInvocation: must not overwrite or hijack convA.
	if rc := RunSessionStart(dir, host1, strings.NewReader(`{"conversation_id":"`+convIntruder+`","cwd":"/workspace/a"}`)); rc != 0 {
		t.Fatalf("host1 intruder SessionStart rc=%d", rc)
	}
	if rc := RunPreInvocation(dir, host1, strings.NewReader(`{"conversationId":"`+convIntruder+`","rootConversationId":"`+convIntruder+`"}`)); rc != 0 {
		t.Fatalf("host1 intruder PreInvocation rc=%d", rc)
	}
	if _, bound := resolveSessionBinding(dir, host1, convIntruder); bound {
		t.Fatal("same-host intruder chat became bound to iidA")
	}
	if bd, bound := resolveSessionBinding(dir, host1, convA); !bound || bd["instance_id"] != iidA {
		t.Fatalf("host1 convA lost binding after intruder chat opened: bd=%v bound=%v", bd, bound)
	}

	// 4. Even though host1's newest reg is now convIntruder, host2 STILL cannot adopt iidA!
	if marks, err := AdoptOrphanedAgyBindings(dir, host2); err != nil || len(marks) != 0 {
		t.Fatalf("host2 adopted iidA while live host1 holds convA: marks=%+v err=%v", marks, err)
	}

	// 5. Concurrent -race storm: host2 hammers SessionStart, PreInvocation, AdoptOrphanedAgyBindings
	// while host1 continues firing PreInvocation and sending MCP messages.
	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				_ = RunSessionStart(dir, host2, strings.NewReader(`{"conversation_id":"`+convA+`"}`))
				_ = RunPreInvocation(dir, host2, strings.NewReader(`{"conversationId":"`+convA+`","rootConversationId":"`+convA+`"}`))
				_, _ = AdoptOrphanedAgyBindings(dir, host2)
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				_ = RunPreInvocation(dir, host1, strings.NewReader(`{"conversationId":"`+convA+`","rootConversationId":"`+convA+`"}`))
			}
		}()
	}
	wg.Wait()

	if hostSessionReg(dir, host2, convA) != nil {
		t.Fatal("host2 acquired convA registration during concurrent live-holder storm")
	}
	if _, _, ok := RestoredBindingForHost(dir, host2); ok {
		t.Fatal("host2 acquired restored mark during concurrent live-holder storm")
	}
	if bd, bound := resolveSessionBinding(dir, host1, convA); !bound || bd["instance_id"] != iidA {
		t.Fatalf("host1 convA binding corrupted during concurrent storm: bd=%v bound=%v", bd, bound)
	}

	// Verify host1 convA can still send via MCP cleanly with exact session attribution.
	resps := runMCPSequence(t, MCPOpts{AttachDir: dir, Host: host1, Aliases: true}, []map[string]any{
		{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "send_message", "arguments": map[string]any{
				"to": "bob", "text": "legit-from-host1", "conversation_id": convA,
			}},
		},
	})
	res, _ := resps[0]["result"].(map[string]any)
	if res == nil || res["isError"] == true {
		t.Fatalf("host1 legitimate send_message failed: %v", resps[0])
	}
	muA.Lock()
	defer muA.Unlock()
	if len(*callsA) != 1 || (*callsA)[0].Session != convA {
		t.Fatalf("cellA recorded calls = %+v, want 1 call for %s", *callsA, convA)
	}
}

// TestAdversarialMultiWindowRestartStorm200Cycles runs 2 bound Antigravity chats + 2 unrelated
// unbound chats through 200 interleaved PreInvocation + proxy restart + restored.json revival
// cycles and proves: 0 messages cross-routed, 0 unbound chats bound, and every restored chat
// keeps its exact approved sid.
func TestAdversarialMultiWindowRestartStorm200Cycles(t *testing.T) {
	t.Setenv(EnvAgyConversationID, "")

	const (
		iidA   = "ins_StormCellA01"
		iidB   = "ins_StormCellB02"
		convA  = "11115704-ec0f-4ed5-943e-5b407f6260a1"
		convB  = "22225704-ec0f-4ed5-943e-5b407f6260b2"
		convU1 = "33335704-ec0f-4ed5-943e-5b407f6260c3"
		convU2 = "44445704-ec0f-4ed5-943e-5b407f6260d4"
		convSb = "55555704-ec0f-4ed5-943e-5b407f6260e5"
	)

	dir := adoptRebootDir(t, map[string]any{
		convA: adoptBinding(iidA, 3, true),
		convB: adoptBinding(iidB, 4, true),
	})
	host := liveTestHost(t)

	// Shared call logs across proxy restarts (each restart spins a fresh httptest.Server).
	var (
		logMu   sync.Mutex
		logA    []recordedMCPProxyCall
		logB    []recordedMCPProxyCall
		srvMu   sync.Mutex
		srvA    *httptest.Server
		srvB    *httptest.Server
		revives atomic.Int64
	)

	startStormProxy := func(iid, cellName string) {
		var dst *[]recordedMCPProxyCall
		if iid == iidA {
			dst = &logA
		} else {
			dst = &logB
		}
		tok := strings.Repeat("a", 64)
		if iid == iidB {
			tok = strings.Repeat("b", 64)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			if r.Body != nil {
				_ = json.NewDecoder(r.Body).Decode(&body)
			}
			sessHdr := r.Header.Get("X-A4sx-Session")
			logMu.Lock()
			*dst = append(*dst, recordedMCPProxyCall{
				Method:  r.Method,
				Path:    r.URL.Path,
				Host:    r.Header.Get("X-A4sx-Host"),
				Session: sessHdr,
				Body:    body,
			})
			logMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPost && r.URL.Path == "/v1/send" {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "cell": cellName, "session": sessHdr})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"bound": true, "cell": cellName, "instance_id": iid,
				"agy_attach": true, "conversation_bound": true, "conversation_id": sessHdr,
			})
		}))

		// Write cell endpoint state atomically.
		var port int
		_, _ = fmt.Sscanf(strings.TrimPrefix(srv.URL, "http://127.0.0.1:"), "%d", &port)
		_ = os.MkdirAll(filepath.Join(dir, "cells"), 0o700)
		stateBytes, _ := json.Marshal(map[string]any{
			"instance_id": iid, "cell": cellName, "mesh_id": "msh_1",
			"port": port, "pid": host.PID, "proc_start": host.Start,
			"token": tok, "agy_attach": true,
		})
		tmp := filepath.Join(dir, "cells", fmt.Sprintf("%s.%d.tmp", iid, revives.Add(1)))
		_ = os.WriteFile(tmp, stateBytes, 0o600)
		_ = os.Rename(tmp, filepath.Join(dir, "cells", iid+".json"))

		srvMu.Lock()
		if iid == iidA {
			if srvA != nil {
				srvA.Close()
			}
			srvA = srv
		} else {
			if srvB != nil {
				srvB.Close()
			}
			srvB = srv
		}
		srvMu.Unlock()
	}

	t.Cleanup(func() {
		srvMu.Lock()
		defer srvMu.Unlock()
		if srvA != nil {
			srvA.Close()
		}
		if srvB != nil {
			srvB.Close()
		}
	})

	stopStormProxy := func(iid string) {
		_ = os.Remove(filepath.Join(dir, "cells", iid+".json"))
		srvMu.Lock()
		if iid == iidA && srvA != nil {
			srvA.Close()
			srvA = nil
		} else if iid == iidB && srvB != nil {
			srvB.Close()
			srvB = nil
		}
		srvMu.Unlock()
	}

	oldStart := StartProxyFunc
	StartProxyFunc = func(_ string, iid string) {
		switch iid {
		case iidA:
			startStormProxy(iidA, "cella")
		case iidB:
			startStormProxy(iidB, "cellb")
		}
	}
	t.Cleanup(func() { StartProxyFunc = oldStart })

	reviveFn := func(_ context.Context, iid string) error {
		StartProxyFunc(dir, iid)
		return nil
	}

	// Initial post-restart adoption -> both cells adopted in restored.json & proxies started.
	reviveBoundAgyProxyOnStart(context.Background(), MCPOpts{AttachDir: dir, Host: host}, newProxyStarterWithRevive(1, reviveFn))

	var sentA, sentB int
	const totalCycles = 200

	for cycle := 0; cycle < totalCycles; cycle++ {
		// Every 25 cycles: simulate full proxy restart + host restart + restored.json revival.
		if cycle%25 == 0 {
			stopStormProxy(iidA)
			stopStormProxy(iidB)
			// Simulate dead previous host in sessions.json and stale restored.json cleared.
			adoptWriteJSON(t, filepath.Join(dir, "sessions.json"), map[string]any{
				"v": 1, "seq": 100 + cycle,
				"regs": []any{
					map[string]any{"host_pid": 999999, "proc_start": "1", "session_id": convA, "seq": 10 + cycle, "source": "startup", "fork": false},
					map[string]any{"host_pid": 999999, "proc_start": "1", "session_id": convB, "seq": 11 + cycle, "source": "startup", "fork": false},
				},
			})
			_ = os.Remove(filepath.Join(dir, RestoredFile))

			// MCP startup adopts orphaned comes-back bindings into restored.json and revives proxies.
			reviveBoundAgyProxyOnStart(context.Background(), MCPOpts{AttachDir: dir, Host: host}, newProxyStarterWithRevive(1, reviveFn))

			// Verify restored marks match exact approved sids and tools are STILL unbound until PreInvocation.
			marks := RestoredBindingsForHost(dir, host)
			if len(marks) != 2 {
				t.Fatalf("cycle %d: restored marks = %d, want 2 (%+v)", cycle, len(marks), marks)
			}
			markByIID := map[string]string{}
			for _, m := range marks {
				markByIID[m.IID] = m.SessionID
			}
			if markByIID[iidA] != convA || markByIID[iidB] != convB {
				t.Fatalf("cycle %d: restored marks mismatch: %+v", cycle, markByIID)
			}
			if _, bound := resolveSessionBinding(dir, host, convA); bound {
				t.Fatalf("cycle %d: restored mark prematurely bound convA before PreInvocation", cycle)
			}
			if _, bound := resolveSessionBinding(dir, host, convB); bound {
				t.Fatalf("cycle %d: restored mark prematurely bound convB before PreInvocation", cycle)
			}
		}

		// Interleave PreInvocation across all 4 chats + subagent noise concurrently.
		var wg sync.WaitGroup
		wg.Add(5)
		go func() {
			defer wg.Done()
			_ = RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+convU1+`","rootConversationId":"`+convU1+`"}`))
		}()
		go func() {
			defer wg.Done()
			_ = RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+convA+`","rootConversationId":"`+convA+`"}`))
		}()
		go func() {
			defer wg.Done()
			_ = RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+convSb+`","rootConversationId":"`+convA+`"}`))
		}()
		go func() {
			defer wg.Done()
			_ = RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+convB+`","rootConversationId":"`+convB+`"}`))
		}()
		go func() {
			defer wg.Done()
			_ = RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+convU2+`","rootConversationId":"`+convU2+`"}`))
		}()
		wg.Wait()

		// Assert invariants on every single cycle:
		// 1. Both approved chats are bound to their exact approved cells.
		if bdA, okA := resolveSessionBinding(dir, host, convA); !okA || bdA["instance_id"] != iidA {
			t.Fatalf("cycle %d: convA binding = (%v, %v), want %s", cycle, bdA, okA, iidA)
		}
		if bdB, okB := resolveSessionBinding(dir, host, convB); !okB || bdB["instance_id"] != iidB {
			t.Fatalf("cycle %d: convB binding = (%v, %v), want %s", cycle, bdB, okB, iidB)
		}
		// 2. Zero unbound chats or subagents ever become bound.
		for _, unboundSID := range []string{convU1, convU2, convSb} {
			if _, bound := resolveSessionBinding(dir, host, unboundSID); bound {
				t.Fatalf("cycle %d: unbound/subagent chat %s became bound!", cycle, unboundSID)
			}
		}
		// 3. Restored marks still point to exact approved sids.
		for _, m := range RestoredBindingsForHost(dir, host) {
			if (m.IID == iidA && m.SessionID != convA) || (m.IID == iidB && m.SessionID != convB) {
				t.Fatalf("cycle %d: restored mark corrupted: %+v", cycle, m)
			}
		}

		// Every 5 cycles: fire interleaved MCP send_message from convA, convB, AND adversarial convU1/convU2.
		if cycle%5 == 0 {
			reqs := []map[string]any{
				{
					"jsonrpc": "2.0", "id": 1, "method": "tools/call",
					"params": map[string]any{"name": "send_message", "arguments": map[string]any{
						"to": "bob", "text": fmt.Sprintf("stormA-%d", cycle), "conversation_id": convA,
					}},
				},
				{
					"jsonrpc": "2.0", "id": 2, "method": "tools/call",
					"params": map[string]any{"name": "send_message", "arguments": map[string]any{
						"to": "bob", "text": fmt.Sprintf("stormU1-%d", cycle), "conversation_id": convU1,
					}},
				},
				{
					"jsonrpc": "2.0", "id": 3, "method": "tools/call",
					"params": map[string]any{"name": "send_message", "arguments": map[string]any{
						"to": "bob", "text": fmt.Sprintf("stormB-%d", cycle), "conversation_id": convB,
					}},
				},
				{
					"jsonrpc": "2.0", "id": 4, "method": "tools/call",
					"params": map[string]any{"name": "send_message", "arguments": map[string]any{
						"to": "bob", "text": fmt.Sprintf("stormU2-%d", cycle), "conversation_id": convU2,
					}},
				},
			}
			resps := runMCPSequence(t, MCPOpts{AttachDir: dir, Host: host, Aliases: true}, reqs)
			if len(resps) != 4 {
				t.Fatalf("cycle %d: got %d MCP responses, want 4", cycle, len(resps))
			}
			// convA and convB must succeed.
			for _, idx := range []int{0, 2} {
				res, _ := resps[idx]["result"].(map[string]any)
				if res == nil || res["isError"] == true {
					t.Fatalf("cycle %d: bound chat req[%d] failed: %v", cycle, idx, resps[idx])
				}
			}
			sentA++
			sentB++
			// convU1 and convU2 MUST fail closed as unbound (isError == true).
			for _, idx := range []int{1, 3} {
				res, _ := resps[idx]["result"].(map[string]any)
				if res == nil || res["isError"] != true {
					t.Fatalf("cycle %d: unbound chat req[%d] was NOT rejected: %v", cycle, idx, resps[idx])
				}
			}
		}
	}

	// Final audit of every single proxy call recorded across all 200 cycles.
	logMu.Lock()
	defer logMu.Unlock()
	if len(logA) != sentA || len(logB) != sentB {
		t.Fatalf("proxy call counts: cellA=%d (want %d), cellB=%d (want %d)", len(logA), sentA, len(logB), sentB)
	}
	for i, c := range logA {
		txt, _ := c.Body["text"].(string)
		if c.Session != convA || !strings.HasPrefix(txt, "stormA-") {
			t.Fatalf("CROSS-ROUTE on cellA[%d]: session=%q text=%q", i, c.Session, txt)
		}
	}
	for i, c := range logB {
		txt, _ := c.Body["text"].(string)
		if c.Session != convB || !strings.HasPrefix(txt, "stormB-") {
			t.Fatalf("CROSS-ROUTE on cellB[%d]: session=%q text=%q", i, c.Session, txt)
		}
	}
}

// TestAdversarialPostMoveAndPostUninstallIsolation proves that after a cell move or after
// PurgeAllStores + unbind/uninstall, stale sids are cleanly rejected, cannot hijack the new
// holder, cannot read purged messages, and cannot re-bind without fresh approval.
func TestAdversarialPostMoveAndPostUninstallIsolation(t *testing.T) {
	t.Setenv(EnvAgyConversationID, "")

	const (
		iidA    = "ins_PostMoveCellA1"
		convOld = "aaaa9999-ec0f-4ed5-943e-5b407f6260a1"
		convNew = "bbbb9999-ec0f-4ed5-943e-5b407f6260b2"
	)

	t.Run("post_move_stale_sid_rejected_even_if_old_entry_remains", func(t *testing.T) {
		dir := t.TempDir()
		host1 := liveTestHost(t)
		host2 := otherLiveTestHost(t)

		// Initially convOld was bound to iidA at seq 5 on host1; then iidA moved to convNew at seq 12.
		// Even if bindings.json still has the superseded convOld entry alongside convNew, convOld
		// MUST be rejected everywhere.
		if !RegisterSession(dir, host1, convOld, "/workspace/old", "startup", false) {
			t.Fatal("RegisterSession host1 convOld failed")
		}
		adoptWriteJSON(t, filepath.Join(dir, "bindings.json"), map[string]any{
			"v":   1,
			"seq": 12,
			"sessions": map[string]any{
				convOld: adoptBinding(iidA, 5, true),
				convNew: adoptBinding(iidA, 12, true),
			},
		})
		// Also seed a stale restored mark for convOld.
		writeRestoredMarks(dir, []RestoredMark{{
			HostPID: host1.PID, ProcStart: host1.Start, SessionID: convOld, IID: iidA, Seq: 5,
		}})

		if _, bound := resolveSessionBinding(dir, host1, convOld); bound {
			t.Fatal("stale superseded convOld still resolved as bound after cell move")
		}
		if _, _, bound := resolveHostBinding(dir, host1); bound {
			t.Fatal("resolveHostBinding returned stale superseded convOld")
		}
		if hbs := resolveHostBindings(dir, host1); len(hbs) != 0 {
			t.Fatalf("resolveHostBindings returned stale superseded bindings: %+v", hbs)
		}
		if _, _, ok := RestoredBindingForHost(dir, host1); ok {
			t.Fatal("stale restored mark for convOld survived cell move to convNew")
		}

		// Stale convOld on host1 must NOT block convNew on host2!
		_, regs := readSessionsDoc(dir)
		binds := readAttachJSON(filepath.Join(dir, "bindings.json"))
		if otherLiveHostHoldsCell(regs, binds, host2, iidA) {
			t.Fatal("stale convOld on host1 blocked host2 from holding moved cell iidA")
		}

		// Stale convOld firing PreInvocation must trigger 0 proxy starts and stay unbound.
		starts := preInvocationStarts(t)
		if rc := RunPreInvocation(dir, host1, strings.NewReader(`{"conversationId":"`+convOld+`","rootConversationId":"`+convOld+`"}`)); rc != 0 {
			t.Fatalf("stale convOld PreInvocation rc=%d", rc)
		}
		if starts.Load() != 0 {
			t.Fatalf("stale convOld PreInvocation started %d proxies, want 0", starts.Load())
		}

		// Meanwhile host2 with convNew cleanly holds the moved cell.
		if !RegisterSession(dir, host2, convNew, "/workspace/new", "startup", false) {
			t.Fatal("RegisterSession host2 convNew failed")
		}
		if bd, bound := resolveSessionBinding(dir, host2, convNew); !bound || bd["instance_id"] != iidA {
			t.Fatalf("moved convNew not bound on host2: bd=%v bound=%v", bd, bound)
		}
	})

	t.Run("post_uninstall_and_purge_all_stores_rejects_stale_sid", func(t *testing.T) {
		dir := t.TempDir()
		host := liveTestHost(t)

		// Bind convOld -> iidA, store a message, create a restored mark.
		if !RegisterSession(dir, host, convOld, "/workspace/old", "startup", false) {
			t.Fatal("RegisterSession convOld failed")
		}
		adoptWriteJSON(t, filepath.Join(dir, "bindings.json"), map[string]any{
			"v":   1,
			"seq": 5,
			"sessions": map[string]any{
				convOld: adoptBinding(iidA, 5, true),
			},
		})
		store := agyattach.NewStore(dir, iidA)
		ref, err := store.Put(agyattach.StoredMessage{
			MsgID: "msg-before-uninstall",
			From:  "peer-x",
			Body:  "sensitive-body",
		})
		if err != nil {
			t.Fatalf("store.Put: %v", err)
		}
		writeRestoredMarks(dir, []RestoredMark{{
			HostPID: host.PID, ProcStart: host.Start, SessionID: convOld, IID: iidA, Seq: 5,
		}})

		// Uninstall / forget cell: PurgeAllStores + UnbindCellInDir + RecordForgotten.
		if err := agyattach.PurgeAllStores(dir); err != nil {
			t.Fatalf("PurgeAllStores: %v", err)
		}
		if forgotten, err := ccattach.UnbindForgottenCellInDir(dir, iidA, "cella"); err != nil || len(forgotten) != 1 || forgotten[0] != convOld {
			t.Fatalf("UnbindForgottenCellInDir = (%v, %v), want [%s]", forgotten, err, convOld)
		}

		// 1. Message store is purged; stale ref returns ErrNoLongerAvailable.
		if _, err := store.ReadMessage(ref); !errors.Is(err, agyattach.ErrNoLongerAvailable) {
			t.Fatalf("store.Get after PurgeAllStores = %v, want ErrNoLongerAvailable", err)
		}
		// 2. Restored mark is invalidated immediately.
		if _, _, ok := RestoredBindingForHost(dir, host); ok {
			t.Fatal("restored mark survived cell unbind/uninstall")
		}
		// 3. AdoptOrphanedAgyBindings adopts 0 marks.
		if marks, err := AdoptOrphanedAgyBindings(dir, host); err != nil || len(marks) != 0 {
			t.Fatalf("AdoptOrphanedAgyBindings after uninstall = (%+v, %v), want empty", marks, err)
		}
		// 4. Stale sid firing PreInvocation stays unbound and starts 0 proxies.
		starts := preInvocationStarts(t)
		if rc := RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+convOld+`","rootConversationId":"`+convOld+`"}`)); rc != 0 {
			t.Fatalf("PreInvocation rc=%d", rc)
		}
		if _, bound := resolveSessionBinding(dir, host, convOld); bound {
			t.Fatal("stale convOld became bound after uninstall via PreInvocation")
		}
		if starts.Load() != 0 {
			t.Fatalf("stale convOld started %d proxies after uninstall", starts.Load())
		}
		// 5. MCP send_message / status returns 409 cell_forgotten, never silently re-binding.
		resps := runMCPSequence(t, MCPOpts{AttachDir: dir, Host: host, Aliases: true}, []map[string]any{
			{
				"jsonrpc": "2.0", "id": 1, "method": "tools/call",
				"params": map[string]any{"name": "send_message", "arguments": map[string]any{
					"to": "bob", "text": "stale-attempt", "conversation_id": convOld,
				}},
			},
		})
		res, _ := resps[0]["result"].(map[string]any)
		if res == nil || res["isError"] != true {
			t.Fatalf("expected MCP error for forgotten cell, got %v", resps[0])
		}
		content, _ := res["content"].([]any)
		first, _ := content[0].(map[string]any)
		var errObj map[string]any
		_ = json.Unmarshal([]byte(strField(first, "text")), &errObj)
		if errObj["error"] != "cell_forgotten" || errObj["status"] != float64(409) {
			t.Fatalf("stale convOld MCP error = %v, want 409 cell_forgotten", errObj)
		}
		// 6. SessionStart emits the one-shot forgotten notice and stays unbound.
		var out bytes.Buffer
		if rc := RunSessionStartWithOutput(dir, host, strings.NewReader(`{"conversation_id":"`+convOld+`"}`), &out); rc != 0 {
			t.Fatalf("RunSessionStartWithOutput rc=%d", rc)
		}
		if strings.TrimSpace(out.String()) == "" {
			t.Fatal("expected one-shot forgotten notice on SessionStart for stale convOld")
		}
		if _, bound := resolveSessionBinding(dir, host, convOld); bound {
			t.Fatal("stale convOld became bound after SessionStart post-uninstall")
		}
		// 7. RegisterSessionForLatestBoundWithUndo refuses re-bind without fresh approval.
		if _, _, err := RegisterSessionForLatestBoundWithUndo(dir, host, iidA, "/workspace/old", "attach"); !errors.Is(err, ErrNoBoundConversation) {
			t.Fatalf("RegisterSessionForLatestBoundWithUndo post-uninstall err=%v, want ErrNoBoundConversation", err)
		}
	})
}
