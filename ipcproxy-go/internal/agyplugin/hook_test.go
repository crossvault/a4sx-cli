package agyplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func liveTestHost(t *testing.T) HostIdentity {
	t.Helper()
	pid := os.Getpid()
	start, err := pf.ProcStart(pid)
	if err != nil {
		t.Fatalf("ProcStart(self): %v", err)
	}
	return HostIdentity{PID: pid, Start: start}
}

func TestSessionStartAndEndLifecycleAndNeverMutatesBindings(t *testing.T) {
	dir := t.TempDir()
	host := liveTestHost(t)

	// Pre-populate bindings.json with an existing bound conversation.
	// SessionStart MUST NEVER touch or overwrite bindings.json (§41.J.4, §41.I.3).
	bindingsPath := filepath.Join(dir, "bindings.json")
	origBindings := `{"v":1,"seq":5,"sessions":{"existing-bound-conv":{"seq":5,"instance_id":"ins_ExistingCell01","mesh_name":"TeamMesh"}}}`
	if err := os.WriteFile(bindingsPath, []byte(origBindings), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pre-populate sessions.json with one dead host and one other live session on this host.
	sessionsPath := filepath.Join(dir, "sessions.json")
	seedSessions := map[string]any{
		"v":   1,
		"seq": 4,
		"regs": []any{
			map[string]any{"host_pid": 999999, "proc_start": "1", "session_id": "dead-conv", "seq": 2, "fork": false},
			map[string]any{"host_pid": host.PID, "proc_start": host.Start, "session_id": "other-live-conv", "seq": 4, "fork": false},
		},
	}
	seedRaw, _ := json.Marshal(seedSessions)
	if err := os.WriteFile(sessionsPath, seedRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Run session-start for a new conversation ID via CLI dispatcher (verified ancestor, no --host-pid flag).
	t.Cleanup(SetAgyHostProbesForTest(
		func() int { return host.PID },
		func(int) (int, error) { return 1, nil },
		func(pid int) (string, error) {
			if pid == host.PID {
				if runtime.GOOS == "windows" {
					return `C:\Program Files\Antigravity\Antigravity.exe`, nil
				}
				return "/usr/bin/antigravity", nil
			}
			return "", os.ErrNotExist
		},
		func(pid int) (string, error) {
			if pid == host.PID {
				return host.Start, nil
			}
			return pf.ProcStart(pid)
		},
	))
	newConv := "0f6b2c1e-1111-4222-8333-944455556601"
	var out bytes.Buffer
	rc := Run(
		[]string{"hook", "session-start", "--attach-dir", dir},
		strings.NewReader(`{"conversation_id":"`+newConv+`","cwd":"/tmp/work"}`),
		&out, &out,
	)
	if rc != 0 {
		t.Fatalf("session-start exited %d, want 0", rc)
	}

	// bindings.json MUST be byte-for-byte unchanged!
	gotBindings, err := os.ReadFile(bindingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBindings) != origBindings {
		t.Fatalf("session-start mutated bindings.json:\ngot:  %s\nwant: %s", gotBindings, origBindings)
	}

	// sessions.json must have pruned dead-conv, kept other-live-conv, and added newConv with seq > 5 and fork: false.
	sess, regs := readSessionsDoc(dir)
	if len(regs) != 2 {
		t.Fatalf("expected 2 live regs after start (pruned dead), got %d: %+v", len(regs), regs)
	}
	var foundNew bool
	for _, r := range regs {
		if r.sid == "dead-conv" {
			t.Fatalf("dead reg should have been pruned: %+v", regs)
		}
		if r.sid == newConv {
			foundNew = true
			if r.pid != host.PID || r.start != host.Start || r.fork || r.seq <= 5 {
				t.Fatalf("unexpected new reg: %+v", r)
			}
		}
	}
	if !foundNew {
		t.Fatalf("newConv %q missing from sessions.json: %+v (doc=%v)", newConv, regs, sess)
	}

	// 2. Updating the same (host_pid, proc_start, session_id) deduplicates and advances seq.
	rc = RunSessionStart(dir, host, strings.NewReader(`{"session_id":"`+newConv+`","source":"resume"}`))
	if rc != 0 {
		t.Fatalf("second session-start exited %d", rc)
	}
	_, regs2 := readSessionsDoc(dir)
	if len(regs2) != 2 {
		t.Fatalf("expected 2 regs after update (deduped), got %d: %+v", len(regs2), regs2)
	}

	// 3. Run session-end for newConv: removes ONLY newConv, keeps other-live-conv, leaves bindings.json untouched.
	rc = Run(
		[]string{"hook", "session-end", "--attach-dir", dir},
		strings.NewReader(`{"session_id":"`+newConv+`"}`),
		&out, &out,
	)
	if rc != 0 {
		t.Fatalf("session-end exited %d, want 0", rc)
	}
	_, regs3 := readSessionsDoc(dir)
	if len(regs3) != 1 || regs3[0].sid != "other-live-conv" {
		t.Fatalf("expected only other-live-conv to remain, got %+v", regs3)
	}
	gotBindings2, _ := os.ReadFile(bindingsPath)
	if string(gotBindings2) != origBindings {
		t.Fatalf("session-end mutated bindings.json")
	}
}

func TestHooksFailOpenOnMalformedEmptyOversizedInvalidConvIDAndMissingDir(t *testing.T) {
	dir := t.TempDir()
	host := liveTestHost(t)

	// Missing sessions.json on session-end -> exits 0 cleanly, creates nothing.
	missingDir := filepath.Join(dir, "does-not-exist")
	if rc := RunSessionEnd(missingDir, host, strings.NewReader(`{"session_id":"conv-1"}`)); rc != 0 {
		t.Fatalf("session-end on missing dir exited %d", rc)
	}
	if _, err := os.Stat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("session-end should not create missing attach dir")
	}

	// Empty, malformed, oversized (> 256 KiB), and invalid conv IDs (leading '-', slash, space) fail open with exit 0.
	badInputs := []string{
		"",
		"not json at all",
		`{"session_id":"-leading-dash"}`,
		`{"conversation_id":"bad/slash"}`,
		`{"session_id":"bad space"}`,
		`{"session_id":"` + strings.Repeat("a", MaxHookStdinBytes+64) + `"}`,
	}
	for i, in := range badInputs {
		if rc := RunSessionStart(dir, host, strings.NewReader(in)); rc != 0 {
			t.Fatalf("case %d: session-start returned %d, want 0", i, rc)
		}
		if rc := RunSessionEnd(dir, host, strings.NewReader(in)); rc != 0 {
			t.Fatalf("case %d: session-end returned %d, want 0", i, rc)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "sessions.json")); !os.IsNotExist(err) {
		t.Fatalf("invalid inputs should not have written sessions.json")
	}
	if _, err := os.Stat(filepath.Join(dir, "bindings.json")); !os.IsNotExist(err) {
		t.Fatalf("session-start must never create bindings.json")
	}
}

func TestResolveHostIgnoresEnvOverridesAndUsesVerifiedAncestor(t *testing.T) {
	self := liveTestHost(t)
	t.Setenv(EnvHostPID, strconv.Itoa(self.PID))
	t.Setenv(EnvHostStart, self.Start)
	restoreNoAgy := SetAgyHostProbesForTest(
		func() int { return self.PID },
		func(int) (int, error) { return 1, nil },
		func(int) (string, error) { return "/bin/bash", nil },
		func(int) (string, error) { return self.Start, nil },
	)
	got := ResolveHost()
	restoreNoAgy()
	if got.Valid() {
		t.Fatalf("B1 violation: ResolveHost trusted env override without verified Antigravity ancestor: %+v", got)
	}
	// Passing removed --host-pid / --proc-start flags to `mcp` must fail flag parsing (exit 2).
	var out bytes.Buffer
	if rc := Run([]string{"mcp", "--host-pid", strconv.Itoa(self.PID)}, strings.NewReader(""), &out, &out); rc != 2 {
		t.Fatalf("expected mcp --host-pid to be rejected with rc=2, got rc=%d", rc)
	}
}

func TestCLIDispatchPreToolGuardFlagAndEnvAndMCPAliasesDefault(t *testing.T) {
	payload := `{"toolCall":{"id":"t","name":"read_file","args":{"Path":"/home/alice/.claude/settings.json"}},"cwd":"/tmp"}`

	// 1-3. pre-tool-guard (default, legacy --protect-roots flag, or legacy env) is ALWAYS a silent pass-through.
	var out bytes.Buffer
	if rc := Run([]string{"hook", "pre-tool-guard"}, strings.NewReader(payload), &out, &out); rc != 0 || out.Len() != 0 {
		t.Fatalf("default CLI pre-tool-guard expected pass, got rc=%d out=%q", rc, out.String())
	}
	out.Reset()
	if rc := Run([]string{"hook", "pre-tool-guard", "--protect-roots"}, strings.NewReader(payload), &out, &out); rc != 0 || out.Len() != 0 {
		t.Fatalf("--protect-roots expected silent pass-through, got rc=%d out=%q", rc, out.String())
	}
	t.Setenv("A4SX_AGY_GUARD_PROTECT_ROOTS", "1")
	out.Reset()
	if rc := Run([]string{"hook", "pre-tool-guard"}, strings.NewReader(payload), &out, &out); rc != 0 || out.Len() != 0 {
		t.Fatalf("legacy env A4SX_AGY_GUARD_PROTECT_ROOTS=1 expected silent pass-through, got rc=%d out=%q", rc, out.String())
	}

	// 4. CLI `mcp` defaults --aliases=true (8 tools) and supports --aliases=false (4 tools).
	listReq := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n"
	out.Reset()
	if rc := Run([]string{"mcp", "--attach-dir", t.TempDir()}, strings.NewReader(listReq), &out, &out); rc != 0 {
		t.Fatalf("mcp default aliases exited %d", rc)
	}
	var m map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &m); err != nil {
		t.Fatal(err)
	}
	if n := len(m["result"].(map[string]any)["tools"].([]any)); n != 8 {
		t.Fatalf("mcp default --aliases=true expected 8 tools, got %d", n)
	}
	out.Reset()
	if rc := Run([]string{"mcp", "--attach-dir", t.TempDir(), "--aliases=false"}, strings.NewReader(listReq), &out, &out); rc != 0 {
		t.Fatalf("mcp --aliases=false exited %d", rc)
	}
	m = nil
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &m); err != nil {
		t.Fatal(err)
	}
	if n := len(m["result"].(map[string]any)["tools"].([]any)); n != 4 {
		t.Fatalf("mcp --aliases=false expected 4 tools, got %d", n)
	}
}

func TestSessionStartVersionGateAndForkFlag(t *testing.T) {
	dir := t.TempDir()
	host := liveTestHost(t)

	// Below minimum version -> skipped cleanly (fail-open, nothing written).
	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"conv-old","antigravity_version":"2.38.9"}`)); rc != 0 {
		t.Fatalf("old version returned %d", rc)
	}
	if _, err := os.Stat(filepath.Join(dir, "sessions.json")); !os.IsNotExist(err) {
		t.Fatal("below-min-version session-start must not write sessions.json")
	}

	// >= 2.39.0 with fork=true -> registered with fork: true.
	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"conv-fork","antigravity_version":"2.39.0","source":"fork"}`)); rc != 0 {
		t.Fatalf("2.39.0 fork returned %d", rc)
	}
	_, regs := readSessionsDoc(dir)
	if len(regs) != 1 || regs[0].sid != "conv-fork" || !regs[0].fork {
		t.Fatalf("expected conv-fork with fork=true, got %+v", regs)
	}
}

func TestSessionStartInvokesStartProxyFuncWhenBoundAndDown(t *testing.T) {
	dir := t.TempDir()
	host := liveTestHost(t)
	const (
		convID = "0f6b2c1e-1111-4222-8333-944455556601"
		iid    = "ins_AgyHookStart01"
	)

	// 1. Default StartProxyFunc is a safe no-op.
	StartProxyFunc(dir, iid)

	origStart := StartProxyFunc
	type startCall struct{ dir, iid string }
	var calls []startCall
	StartProxyFunc = func(gotDir, gotIID string) { calls = append(calls, startCall{gotDir, gotIID}) }
	t.Cleanup(func() { StartProxyFunc = origStart })

	// 2. Unbound session -> StartProxyFunc is NOT called.
	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+convID+`"}`)); rc != 0 {
		t.Fatalf("unbound session-start rc=%d", rc)
	}
	if len(calls) != 0 {
		t.Fatalf("unbound session-start invoked StartProxyFunc: %v", calls)
	}

	// 3. Bound session with proxy down -> StartProxyFunc IS invoked with (attachDir, iid), and bindings.json is untouched.
	bindingsPath := filepath.Join(dir, "bindings.json")
	origBindings := `{"v":1,"seq":5,"sessions":{"` + convID + `":{"seq":5,"instance_id":"` + iid + `","mesh_name":"TeamMesh"}}}`
	if err := os.WriteFile(bindingsPath, []byte(origBindings), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+convID+`"}`)); rc != 0 {
		t.Fatalf("bound session-start rc=%d", rc)
	}
	if len(calls) != 1 || calls[0].dir != dir || calls[0].iid != iid {
		t.Fatalf("expected StartProxyFunc(%q, %q), got %v", dir, iid, calls)
	}
	if got, _ := os.ReadFile(bindingsPath); string(got) != origBindings {
		t.Fatalf("session-start mutated bindings.json: %s", got)
	}

	// 4. Bound session with live agy_attach=true proxy -> StartProxyFunc is NOT called.
	cellsDir := filepath.Join(dir, "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeState := func(agy bool) {
		st := map[string]any{
			"v": 1, "pid": host.PID, "proc_start": host.Start, "port": 12345,
			"token": strings.Repeat("a", 64), "cell": "winpc-agy", "instance_id": iid, "agy_attach": agy,
		}
		raw, _ := json.Marshal(st)
		if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeState(true)
	calls = nil
	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+convID+`"}`)); rc != 0 {
		t.Fatalf("live agy session-start rc=%d", rc)
	}
	if len(calls) != 0 {
		t.Fatalf("live agy_attach proxy should not trigger StartProxyFunc: %v", calls)
	}

	// 5. §41.J.1 (B1): Bound session with live proxy lacking agy_attach=true -> MUST NOT replace it;
	// StartProxyFunc is NOT called (Antigravity attaches in pull mode via status + read_message).
	writeState(false)
	calls = nil
	if rc := RunSessionStart(dir, host, strings.NewReader(`{"conversation_id":"`+convID+`"}`)); rc != 0 {
		t.Fatalf("non-agy live session-start rc=%d", rc)
	}
	if len(calls) != 0 {
		t.Fatalf("§41.J.1 violation: live non-agy proxy must not trigger StartProxyFunc: %v", calls)
	}
}

func TestResolveVerifiedAgyHostNeverFallsBackToPPID(t *testing.T) {
	// N1: per-OS exact basename allowlists; Linux is strictly case-sensitive.
	for _, tc := range []struct {
		goos, path string
		want       bool
	}{
		{"linux", "", false},
		{"linux", "/tmp/notantigravity-helper", false},
		{"linux", "/usr/local/bin/language_server_evil", false},
		{"linux", "/usr/bin/Antigravity", false}, // case-sensitive on Linux!
		{"linux", "/usr/bin/antigravity.exe", false},
		{"linux", "/usr/lib/antigravity/language_server_windows_x64.exe", false},
		{"linux", "/usr/bin/antigravity", true},
		{"linux", "/usr/lib/antigravity/language_server_linux_x64", true},
		{"darwin", "/Applications/Antigravity.app/Contents/MacOS/Antigravity", true},
		{"darwin", "/Applications/Antigravity.app/Contents/Resources/language_server_macos_arm", true},
		{"darwin", "/tmp/language_server_linux_x64", false},
		{"windows", `C:\Users\jane\AppData\Local\Programs\Antigravity\Antigravity.exe`, true},
		{"windows", `C:\Users\jane\AppData\Local\Programs\Antigravity\bin\language_server_windows_x64.exe`, true},
		{"windows", `C:\Users\evil\antigravity-fake.exe`, false},
		{"windows", `C:\Users\evil\antigravity`, false},
	} {
		if got := isAgyHostExeForOS(tc.goos, tc.path); got != tc.want {
			t.Fatalf("isAgyHostExeForOS(%q, %q) = %v, want %v", tc.goos, tc.path, got, tc.want)
		}
	}

	// B1: A4SX_AGY_HOST_PID / A4SX_AGY_HOST_START env vars MUST be ignored by ResolveVerifiedAgyHost!
	host := liveTestHost(t)
	t.Setenv(EnvHostPID, strconv.Itoa(host.PID))
	t.Setenv(EnvHostStart, host.Start)
	restoreNoAgy := SetAgyHostProbesForTest(
		func() int { return 5000 },
		func(pid int) (int, error) { return 1, nil },
		func(pid int) (string, error) { return "/tmp/notantigravity-helper", nil },
		func(pid int) (string, error) { return "start-5000", nil },
	)
	if got, ok := ResolveVerifiedAgyHost(); ok {
		restoreNoAgy()
		t.Fatalf("B1 violation: ResolveVerifiedAgyHost trusted env override or spoofed exe, got (%+v, true)", got)
	}
	restoreNoAgy()

	// Real 2-hop ancestor walk (shell -> antigravity) succeeds with matching pre/post ProcStart.
	validExe := "/usr/lib/antigravity/language_server_linux_x64"
	if runtime.GOOS == "windows" {
		validExe = `C:\Program Files\Antigravity\language_server_windows_x64.exe`
	} else if runtime.GOOS == "darwin" {
		validExe = "/Applications/Antigravity.app/Contents/Resources/language_server_macos_arm"
	}
	restoreWalk := SetAgyHostProbesForTest(
		func() int { return 6001 },
		func(pid int) (int, error) {
			if pid == 6001 {
				return 6000, nil
			}
			return 1, nil
		},
		func(pid int) (string, error) {
			if pid == 6001 {
				return "/bin/bash", nil
			}
			return validExe, nil
		},
		func(pid int) (string, error) {
			return fmt.Sprintf("start-%d", pid), nil
		},
	)
	got, ok := ResolveVerifiedAgyHost()
	restoreWalk()
	if !ok || got.PID != 6000 || got.Start != "start-6000" {
		t.Fatalf("ResolveVerifiedAgyHost 2-hop walk = (%+v, %v), want (PID=6000 Start=start-6000, true)", got, ok)
	}

	// PID-reuse TOCTOU guard: if ProcStart changes between before and after ExePath, reject!
	calls := 0
	restoreTOCTOU := SetAgyHostProbesForTest(
		func() int { return 7000 },
		func(pid int) (int, error) { return 1, nil },
		func(pid int) (string, error) { return validExe, nil },
		func(pid int) (string, error) {
			calls++
			return fmt.Sprintf("start-reuse-%d", calls), nil
		},
	)
	if gotReuse, okReuse := ResolveVerifiedAgyHost(); okReuse {
		restoreTOCTOU()
		t.Fatalf("TOCTOU guard failed: accepted reused PID (%+v, true)", gotReuse)
	}
	restoreTOCTOU()
}

// B1 two-window hook regression: when window A is live and holds a cell binding, window B's
// SessionStart / RegisterSession for that conversation MUST be refused without modifying sessions.json.
func TestRegisterSessionRefusesWhenOtherLiveHostHoldsCell(t *testing.T) {
	dir := t.TempDir()
	hostA := liveTestHost(t)
	otherPID := os.Getppid()
	otherStart, err := pf.ProcStart(otherPID)
	if err != nil || otherStart == "" || otherPID == hostA.PID {
		t.Fatalf("cannot resolve distinct live second host pid=%d start=%q err=%v", otherPID, otherStart, err)
	}
	hostB := HostIdentity{PID: otherPID, Start: otherStart}

	const conv = "4cf4bf1f-ec0f-4ed5-943e-5b407f6260e4"
	const iid = "ins_TwoWinHook01"
	bindRaw, _ := json.Marshal(map[string]any{
		"v": 1, "seq": 2,
		"sessions": map[string]any{
			conv: map[string]any{"seq": 2, "instance_id": iid, "cell": "bob", "harness": "agy-attach"},
		},
	})
	if err := os.WriteFile(filepath.Join(dir, "bindings.json"), bindRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if !RegisterSession(dir, hostA, conv, "/tmp/a", "startup", false) {
		t.Fatal("hostA RegisterSession failed")
	}
	before, err := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	if RegisterSession(dir, hostB, conv, "/tmp/b", "startup", false) {
		t.Fatal("B1 violation: hostB RegisterSession succeeded while live hostA holds cell")
	}
	after, err := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("B1 violation: refused hostB mutated sessions.json:\nbefore=%s\nafter=%s", before, after)
	}
}

// K4 / W11 RED-before test §4.3 (hook part): otherLiveHostHoldsCell and RunSessionStart /
// RunPreInvocation must handle multiple bound conversations on the same live host without
// collapsing to newest-only.
func TestMultiChatHookPerSessionAndOtherHostHoldsAllCells(t *testing.T) {
	const (
		iidA  = "ins_AgyMultiA01"
		iidB  = "ins_AgyMultiB02"
		convA = "1111bf1f-ec0f-4ed5-943e-5b407f6260a1"
		convB = "2222bf1f-ec0f-4ed5-943e-5b407f6260b2"
	)
	dir := t.TempDir()
	host1 := liveTestHost(t)
	host2 := otherLiveTestHost(t)

	// host2 holds BOTH convA (seq 1 -> cellA) and convB (seq 2 -> cellB).
	if !RegisterSession(dir, host2, convA, "/tmp/a", "startup", false) {
		t.Fatal("RegisterSession host2 convA failed")
	}
	if !RegisterSession(dir, host2, convB, "/tmp/b", "startup", false) {
		t.Fatal("RegisterSession host2 convB failed")
	}
	binds := map[string]any{
		"v": 1, "seq": 5,
		"sessions": map[string]any{
			convA: map[string]any{"seq": 4, "instance_id": iidA, "cell": "cella", "harness": "agy-attach"},
			convB: map[string]any{"seq": 5, "instance_id": iidB, "cell": "cellb", "harness": "agy-attach"},
		},
	}
	adoptWriteJSON(t, filepath.Join(dir, "bindings.json"), binds)
	_, regs := readSessionsDoc(dir)
	if !otherLiveHostHoldsCell(regs, binds, host1, iidA) {
		t.Fatal("otherLiveHostHoldsCell missed cellA held by host2 alongside newer cellB")
	}
	if !otherLiveHostHoldsCell(regs, binds, host1, iidB) {
		t.Fatal("otherLiveHostHoldsCell missed cellB held by host2")
	}

	// On host2, RunPreInvocation for convA (older seq than convB) must still trigger StartProxyFunc for iidA!
	var started []string
	oldStart := StartProxyFunc
	StartProxyFunc = func(_ string, iid string) { started = append(started, iid) }
	t.Cleanup(func() { StartProxyFunc = oldStart })

	if rc := RunPreInvocation(dir, host2, strings.NewReader(`{"conversationId":"`+convA+`","rootConversationId":"`+convA+`"}`)); rc != 0 {
		t.Fatalf("RunPreInvocation convA rc=%d", rc)
	}
	if len(started) != 1 || started[0] != iidA {
		t.Fatalf("RunPreInvocation convA started=%v, want [%s]", started, iidA)
	}
}

func TestHooksAndMCPReviveStaleProxy(t *testing.T) {
	t.Setenv(EnvAgyVersion, "2.39.0")
	selfHost := liveTestHost(t)
	const convID = "55555555-6666-7777-8888-999999999999"
	const iid = "ins_StaleHookCell000000000000001"
	const otherIID = "ins_StaleHookCell000000000000002"

	writeCellState := func(t *testing.T, dir, cellIID string, agyAttach, pushMissing bool, envPID int, envStart string) {
		t.Helper()
		cellsDir := filepath.Join(dir, "cells")
		if err := os.MkdirAll(cellsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		doc := map[string]any{
			"v":                   1,
			"pid":                 selfHost.PID,
			"proc_start":          selfHost.Start,
			"port":                44123,
			"token":               strings.Repeat("b", 64),
			"cell":                "bob",
			"instance_id":         cellIID,
			"agy_attach":          agyAttach,
			"push_env_missing":    pushMissing,
			"env_host_pid":        envPID,
			"env_host_proc_start": envStart,
		}
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cellsDir, cellIID+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		name        string
		agyAttach   bool
		pushMissing bool
		envPID      int
		envStart    string
		callerEnv   bool
		wantStart   bool
	}{
		{"stale_dead_env_host", true, false, 999999, "1", false, true},
		{"stale_push_env_missing_with_env", true, true, selfHost.PID, selfHost.Start, true, true},
		{"healthy_live_env_host", true, false, selfHost.PID, selfHost.Start, true, false},
		{"push_missing_without_caller_env", true, true, selfHost.PID, selfHost.Start, false, false},
		{"non_agy_harness_never_replaced", false, true, 999999, "1", true, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.callerEnv {
				t.Setenv("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:4242")
				t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf")
			} else {
				t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
				t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
			}

			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "bindings.json"), []byte(`{"v":1,"seq":1,"sessions":{"`+convID+`":{"seq":1,"instance_id":"`+iid+`","cell":"bob","harness":"agy-attach"}}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			writeCellState(t, dir, iid, tc.agyAttach, tc.pushMissing, tc.envPID, tc.envStart)
			// Another cell with a stale proxy must never be started by hooks or MCP startup for this cell.
			writeCellState(t, dir, otherIID, true, false, 999999, "1")

			var started []string
			origStart := StartProxyFunc
			StartProxyFunc = func(_ string, gotIID string) { started = append(started, gotIID) }
			t.Cleanup(func() { StartProxyFunc = origStart })

			// 1. RunSessionStart
			if rc := RunSessionStart(dir, selfHost, strings.NewReader(`{"conversation_id":"`+convID+`"}`)); rc != 0 {
				t.Fatalf("RunSessionStart rc=%d", rc)
			}
			if tc.wantStart {
				if len(started) != 1 || started[0] != iid {
					t.Fatalf("RunSessionStart started=%v, want [%s]", started, iid)
				}
			} else if len(started) != 0 {
				t.Fatalf("RunSessionStart unexpectedly started %v", started)
			}

			// 2. RunPreInvocation
			started = nil
			if rc := RunPreInvocation(dir, selfHost, strings.NewReader(`{"conversationId":"`+convID+`","rootConversationId":"`+convID+`"}`)); rc != 0 {
				t.Fatalf("RunPreInvocation rc=%d", rc)
			}
			if tc.wantStart {
				if len(started) != 1 || started[0] != iid {
					t.Fatalf("RunPreInvocation started=%v, want [%s]", started, iid)
				}
			} else if len(started) != 0 {
				t.Fatalf("RunPreInvocation unexpectedly started %v", started)
			}

			// 3. reviveBoundAgyProxyOnStart
			var calls atomic.Int32
			var got sync.Map
			reviveBoundAgyProxyOnStart(context.Background(), MCPOpts{AttachDir: dir, Host: selfHost}, countingStarter(&calls, &got))
			if tc.wantStart {
				if calls.Load() != 1 {
					t.Fatalf("reviveBoundAgyProxyOnStart calls=%d, want 1", calls.Load())
				}
				if _, ok := got.Load(iid); !ok {
					t.Fatalf("reviveBoundAgyProxyOnStart did not revive %s", iid)
				}
				if _, ok := got.Load(otherIID); ok {
					t.Fatalf("reviveBoundAgyProxyOnStart touched another cell %s", otherIID)
				}
			} else if calls.Load() != 0 {
				t.Fatalf("reviveBoundAgyProxyOnStart unexpectedly called %d times", calls.Load())
			}
		})
	}
}
