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
)

func preInvocationStarts(t *testing.T) *atomic.Int32 {
	t.Helper()
	var starts atomic.Int32
	old := StartProxyFunc
	StartProxyFunc = func(string, string) { starts.Add(1) }
	t.Cleanup(func() { StartProxyFunc = old })
	return &starts
}

// A restored chat woken by `agentapi send-message` gets no SessionStart but a PreInvocation: that
// registers it like SessionStart, so its tools become bound by its own event and its proxy is ensured.
func TestPreInvocationBindsWokenRestoredChat(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	host := liveTestHost(t)
	var calls atomic.Int32
	var got sync.Map
	reviveBoundAgyProxyOnStart(context.Background(), MCPOpts{AttachDir: dir, Host: host}, countingStarter(&calls, &got))
	if _, _, bound := resolveHostBinding(dir, host); bound {
		t.Fatal("restored mark bound tools before the chat's own event")
	}
	starts := preInvocationStarts(t)
	if rc := RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+adoptConvA+`","rootConversationId":"`+adoptConvA+`","initialNumSteps":3}`)); rc != 0 {
		t.Fatalf("RunPreInvocation rc=%d", rc)
	}
	if sid, bd, bound := resolveHostBinding(dir, host); !bound || sid != adoptConvA || bd["instance_id"] != adoptIIDA {
		t.Fatalf("woken restored chat not bound: sid=%q bound=%v", sid, bound)
	}
	if starts.Load() != 1 {
		t.Fatalf("proxy ensure calls = %d, want 1", starts.Load())
	}
	// Fast path: already this host's newest registration -> sessions.json untouched.
	before, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	_ = RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+adoptConvA+`"}`))
	after, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if !bytes.Equal(before, after) {
		t.Fatal("fast path re-registered the conversation")
	}
}

// An unrelated chat's PreInvocation makes it newest only for itself (existing semantics): it stays
// unbound, nothing is started, and the restored push target is unchanged.
func TestPreInvocationUnrelatedChatKeepsRestoredTarget(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	host := liveTestHost(t)
	if adopted, _, err := AdoptOrphanedAgyBinding(dir, host); !adopted || err != nil {
		t.Fatalf("adoption failed: %v %v", adopted, err)
	}
	starts := preInvocationStarts(t)
	if rc := RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+adoptConvX+`"}`)); rc != 0 {
		t.Fatalf("RunPreInvocation rc=%d", rc)
	}
	if reg := newestHostReg(dir, host); reg == nil || reg.sid != adoptConvX {
		t.Fatalf("unrelated chat is not the newest registration: %+v", reg)
	}
	if _, _, bound := resolveHostBinding(dir, host); bound {
		t.Fatal("unrelated chat became bound")
	}
	if starts.Load() != 0 {
		t.Fatalf("unrelated chat started %d proxies", starts.Load())
	}
	if sid, iid, ok := RestoredBindingForHost(dir, host); !ok || sid != adoptConvA || iid != adoptIIDA {
		t.Fatalf("restored push target changed: %q %q %v", sid, iid, ok)
	}
}

// A subagent turn (conversationId != rootConversationId) never replaces the parent chat's registration.
func TestPreInvocationSubagentTurnIsNoop(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	host := liveTestHost(t)
	starts := preInvocationStarts(t)
	if rc := RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+adoptConvA+`"}`)); rc != 0 {
		t.Fatalf("rc=%d", rc)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	n := starts.Load()
	if rc := RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+adoptConvX+`","rootConversationId":"`+adoptConvA+`"}`)); rc != 0 {
		t.Fatalf("rc=%d", rc)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if !bytes.Equal(before, after) || starts.Load() != n {
		t.Fatal("subagent PreInvocation changed the registration or started a proxy")
	}
	if sid, _, bound := resolveHostBinding(dir, host); !bound || sid != adoptConvA {
		t.Fatalf("parent chat lost its binding: %q %v", sid, bound)
	}
}

func TestPreInvocationEnvFallbackAndFailOpen(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	host := liveTestHost(t)
	preInvocationStarts(t)
	t.Setenv(EnvAgyConversationID, adoptConvA)
	if rc := RunPreInvocation(dir, host, strings.NewReader(`{}`)); rc != 0 {
		t.Fatalf("rc=%d", rc)
	}
	if sid, _, bound := resolveHostBinding(dir, host); !bound || sid != adoptConvA {
		t.Fatalf("env conversation id not registered: %q %v", sid, bound)
	}
	t.Setenv(EnvAgyConversationID, "")
	for _, in := range []string{"", "not json", `{"conversationId":"bad id!"}`} {
		if rc := RunPreInvocation(dir, host, strings.NewReader(in)); rc != 0 {
			t.Fatalf("rc=%d for %q", rc, in)
		}
	}
	if rc := RunPreInvocation(dir, HostIdentity{}, strings.NewReader(`{"conversationId":"`+adoptConvX+`"}`)); rc != 0 {
		t.Fatalf("rc=%d for invalid host", rc)
	}
	var out, errb bytes.Buffer
	if rc := Run([]string{"hook", "pre-invocation", "--attach-dir", dir}, strings.NewReader(`{"conversationId":"`+adoptConvX+`"}`), &out, &errb); rc != 0 || out.Len() != 0 || errb.Len() != 0 {
		t.Fatalf("CLI pre-invocation rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
}

// The PreInvocation hook is installed next to SessionStart/SessionEnd, recognised as ours, and replaced
// (never duplicated) on refresh.
func TestHooksJSONInstallsPreInvocationIdempotently(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "a4sx")
	if os.PathSeparator == '\\' {
		exe += ".exe"
	}
	raw, err := buildHooksJSON(map[string]any{}, exe)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	raw2, err := buildHooksJSON(doc, exe)
	if err != nil {
		t.Fatal(err)
	}
	var doc2 map[string]any
	if err := json.Unmarshal(raw2, &doc2); err != nil {
		t.Fatal(err)
	}
	group, _ := doc2[agyHookGroupKey].(map[string]any)
	list, _ := group["PreInvocation"].([]any)
	if len(list) != 1 {
		t.Fatalf("PreInvocation entries = %d after refresh, want 1: %s", len(list), raw2)
	}
	h, _ := list[0].(map[string]any)
	if _, hasWrapper := h["hooks"]; hasWrapper {
		t.Fatalf("PreInvocation must be flat (no hooks wrapper): %v", h)
	}
	want := `"` + exe + `" agy-plugin hook pre-invocation`
	if h["command"] != want {
		t.Fatalf("PreInvocation command = %v, want %q", h["command"], want)
	}
	if isOurs, _, _, _ := classifyOurHookObj("PreInvocation", h); !isOurs {
		t.Fatal("PreInvocation hook not recognised as ours")
	}
	if l, _ := group["SessionStart"].([]any); len(l) != 1 {
		t.Fatalf("SessionStart entries = %d, want 1", len(l))
	}
	if _, hasEnd := group["SessionEnd"]; hasEnd {
		t.Fatalf("SessionEnd must not be emitted: %s", raw2)
	}
}

// Finding 1 (a): SessionStart(source="fork") registers fork=true and stays unbound (§41.I.3, HAP-LA-03).
// PreInvocation MUST keep the existing (host, sid) registration's fork flag and seq (never overwriting
// with fork=false) so the forked chat stays unbound.
func TestPreInvocationForkStaysUnbound(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	host := liveTestHost(t)
	starts := preInvocationStarts(t)
	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+adoptConvA+`","source":"fork"}`)); rc != 0 {
		t.Fatalf("RunSessionStart(fork) rc=%d", rc)
	}
	regBefore := hostSessionReg(dir, host, adoptConvA)
	if regBefore == nil || !regBefore.fork {
		t.Fatalf("expected fork=true reg after SessionStart(fork), got %+v", regBefore)
	}
	if _, bound := resolveSessionBinding(dir, host, adoptConvA); bound {
		t.Fatal("forked chat became bound after SessionStart(fork)")
	}
	before, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if rc := RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+adoptConvA+`","rootConversationId":"`+adoptConvA+`"}`)); rc != 0 {
		t.Fatalf("RunPreInvocation rc=%d", rc)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if !bytes.Equal(before, after) {
		t.Fatalf("PreInvocation overwrote existing fork registration:\nbefore=%s\nafter=%s", before, after)
	}
	regAfter := hostSessionReg(dir, host, adoptConvA)
	if regAfter == nil || !regAfter.fork || regAfter.seq != regBefore.seq {
		t.Fatalf("fork reg mutated: before=%+v after=%+v", regBefore, regAfter)
	}
	if _, bound := resolveSessionBinding(dir, host, adoptConvA); bound {
		t.Fatal("forked chat became bound to parent cell after PreInvocation")
	}
	if _, _, bound := resolveHostBinding(dir, host); bound {
		t.Fatal("resolveHostBinding bound forked chat after PreInvocation")
	}
	if starts.Load() != 0 {
		t.Fatalf("unbound fork started %d proxies, want 0", starts.Load())
	}
}

// Finding 1 (b): SessionStart(source="fork") -> post-fork attach (bseq > reg.seq) -> PreInvocation
// MUST preserve fork=true and original reg.seq so the post-fork binding remains bound.
func TestPreInvocationPostForkAttachStaysBound(t *testing.T) {
	dir := adoptRebootDir(t, map[string]any{adoptConvA: adoptBinding(adoptIIDA, 3, true)})
	host := liveTestHost(t)
	starts := preInvocationStarts(t)
	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+adoptConvA+`","source":"fork"}`)); rc != 0 {
		t.Fatalf("RunSessionStart(fork) rc=%d", rc)
	}
	regBefore := hostSessionReg(dir, host, adoptConvA)
	if regBefore == nil || !regBefore.fork {
		t.Fatalf("expected fork=true reg after SessionStart(fork), got %+v", regBefore)
	}
	// Simulate explicit post-fork attach: binding seq strictly greater than fork reg seq.
	postSeq := int(regBefore.seq) + 5
	adoptWriteJSON(t, filepath.Join(dir, "bindings.json"), map[string]any{
		"v":   1,
		"seq": postSeq,
		"sessions": map[string]any{
			adoptConvA: adoptBinding(adoptIIDA, postSeq, true),
		},
	})
	if bd, bound := resolveSessionBinding(dir, host, adoptConvA); !bound || bd["instance_id"] != adoptIIDA {
		t.Fatalf("post-fork attach not bound before PreInvocation: bd=%v bound=%v", bd, bound)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if rc := RunPreInvocation(dir, host, strings.NewReader(`{"conversationId":"`+adoptConvA+`","rootConversationId":"`+adoptConvA+`"}`)); rc != 0 {
		t.Fatalf("RunPreInvocation rc=%d", rc)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if !bytes.Equal(before, after) {
		t.Fatalf("PreInvocation overwrote post-fork registration:\nbefore=%s\nafter=%s", before, after)
	}
	regAfter := hostSessionReg(dir, host, adoptConvA)
	if regAfter == nil || !regAfter.fork || regAfter.seq != regBefore.seq {
		t.Fatalf("post-fork reg mutated: before=%+v after=%+v", regBefore, regAfter)
	}
	if bd, bound := resolveSessionBinding(dir, host, adoptConvA); !bound || bd["instance_id"] != adoptIIDA {
		t.Fatalf("post-fork attach lost binding after PreInvocation: bd=%v bound=%v", bd, bound)
	}
	if starts.Load() != 1 {
		t.Fatalf("post-fork bound chat proxy ensure calls = %d, want 1", starts.Load())
	}
}
