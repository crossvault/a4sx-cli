package attachcmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// agyProxy starts a running agy-attach proxy of THIS build (not foreign): a sleeper whose argv names the
// cell, with an agy state file carrying extra fields.
func (f *startFix) agyProxy(t *testing.T, extra pyjson.Obj) int {
	t.Helper()
	return f.agyProxyForCell(t, testIID, "bob", extra)
}

func (f *startFix) agyProxyForCell(t *testing.T, iid, cellName string, extra pyjson.Obj) int {
	t.Helper()
	exe, _ := os.Executable()
	c := exec.Command(exe, "--mesh-cell", iid)
	c.Env = append(os.Environ(), helperEnv+"=sleep")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	f.kids = append(f.kids, c)
	done := make(chan struct{})
	f.reaped = append(f.reaped, done)
	go func() { _ = c.Wait(); close(done) }()
	testiso.WaitCmdline(t, c.Process.Pid, "")
	var start string
	for i := 0; i < 100 && start == ""; i++ {
		if p := cli.Proc(c.Process.Pid); p != nil {
			start = p.Start
		}
		time.Sleep(20 * time.Millisecond)
	}
	b, _ := os.ReadFile(exe)
	sum := sha256.Sum256(b)
	st := pyjson.Obj{{K: "v", V: 1}, {K: "pid", V: c.Process.Pid}, {K: "proc_start", V: start}, {K: "port", V: 1},
		{K: "token", V: strings.Repeat("a", 64)}, {K: "cell", V: cellName}, {K: "instance_id", V: iid},
		{K: "impl", V: "go"}, {K: "exe", V: exe}, {K: "exe_sha", V: hex.EncodeToString(sum[:])},
		{K: "client_version", V: cli.Version}, {K: "agy_attach", V: true}}
	st = append(st, extra...)
	d, _ := ccattach.Dir()
	_ = os.MkdirAll(filepath.Join(d, "cells"), 0o700)
	if err := os.WriteFile(filepath.Join(d, "cells", iid+".json"), []byte(pyjson.Dumps(st)), 0o600); err != nil {
		t.Fatal(err)
	}
	live := ccattach.ProxyState(iid)
	if live == nil || foreign(live, iid) || liveHarness(live, iid) != cli.AgyAttachHarness {
		t.Fatalf("the agy proxy's state isn't a live agy proxy of this build: %v", live)
	}
	return c.Process.Pid
}

func TestAgyProxyStaleDecision(t *testing.T) {
	self := cli.Proc(os.Getpid())
	selfHost := agyplugin.HostIdentity{PID: os.Getpid(), Start: self.Start}
	otherHost := agyplugin.HostIdentity{PID: os.Getpid() + 1, Start: self.Start + "x"}
	liveHost := pyjson.Obj{{K: "env_host_pid", V: os.Getpid()}, {K: "env_host_proc_start", V: self.Start}}
	deadHost := pyjson.Obj{{K: "env_host_pid", V: 999999}, {K: "env_host_proc_start", V: "1"}}
	ready := pyjson.KV{K: "push_env_missing", V: false}
	missing := pyjson.KV{K: "push_env_missing", V: true}
	for _, tc := range []struct {
		name       string
		st         pyjson.Obj
		callerEnv  bool
		callerHost agyplugin.HostIdentity
		want       bool
	}{
		{"old_state_push_ready", pyjson.Obj{ready}, true, selfHost, false},
		{"old_state_no_push_field", pyjson.Obj{}, true, selfHost, false},
		{"old_state_push_missing_caller_without_env", pyjson.Obj{missing}, false, selfHost, false},
		{"old_state_push_missing_caller_with_env", pyjson.Obj{missing}, true, selfHost, true},
		{"old_state_push_missing_caller_unverified", pyjson.Obj{missing}, true, agyplugin.HostIdentity{}, false},
		{"live_host_push_ready", append(append(pyjson.Obj{}, liveHost...), ready), true, selfHost, false},
		{"live_host_push_missing_caller_with_env", append(append(pyjson.Obj{}, liveHost...), missing), true, selfHost, true},
		{"live_host_push_missing_caller_without_env", append(append(pyjson.Obj{}, liveHost...), missing), false, selfHost, false},
		{"live_other_host_push_missing_caller_with_env", append(append(pyjson.Obj{}, liveHost...), missing), true, otherHost, false},
		{"live_host_push_missing_caller_unverified", append(append(pyjson.Obj{}, liveHost...), missing), true, agyplugin.HostIdentity{}, false},
		{"dead_host_push_ready", append(append(pyjson.Obj{}, deadHost...), ready), false, agyplugin.HostIdentity{}, true},
		{"dead_host_push_missing", append(append(pyjson.Obj{}, deadHost...), missing), false, agyplugin.HostIdentity{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := agyProxyStale(cli.Obj(tc.st), tc.callerEnv, tc.callerHost); got != tc.want {
				t.Fatalf("agyProxyStale = %v, want %v", got, tc.want)
			}
		})
	}
}

// A running agy-attach proxy whose recorded Antigravity host is gone (restart) is replaced by the hook
// start; one whose host lives with push ready, or an old state without the host fields, is kept.
func TestStartForHookAgyReplacesStaleProxyOnly(t *testing.T) {
	self := cli.Proc(os.Getpid())
	for _, tc := range []struct {
		name      string
		extra     pyjson.Obj
		callerEnv bool
		replace   bool
	}{
		{name: "dead_env_host_replaced", extra: pyjson.Obj{{K: "push_env_missing", V: false}, {K: "env_host_pid", V: 999999}, {K: "env_host_proc_start", V: "1"}}, replace: true},
		{name: "live_env_host_push_ready_kept", extra: pyjson.Obj{{K: "push_env_missing", V: false}, {K: "env_host_pid", V: os.Getpid()}, {K: "env_host_proc_start", V: self.Start}}, callerEnv: true},
		{name: "old_state_push_ready_kept", extra: pyjson.Obj{{K: "push_env_missing", V: false}}, callerEnv: true},
		{name: "old_state_push_missing_caller_without_env_kept", extra: pyjson.Obj{{K: "push_env_missing", V: true}}},
		{name: "old_state_push_missing_caller_with_env_replaced", extra: pyjson.Obj{{K: "push_env_missing", V: true}}, callerEnv: true, replace: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFix(t, "{}")
			clearProxyEnvVariants(t)
			t.Setenv(agyattach.EnvHostEnv, "") // StartForHookAgy sets it in this process
			if tc.callerEnv {
				t.Setenv("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:4242")
				t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf")
			} else {
				t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
				t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
			}
			oldHost := resolveAgyEnvHost
			resolveAgyEnvHost = func() (agyplugin.HostIdentity, bool) {
				return agyplugin.HostIdentity{PID: os.Getpid(), Start: self.Start}, true
			}
			defer func() { resolveAgyEnvHost = oldHost }()
			c := f.cell
			old := hookEntry
			hookEntry = func(iid string) *cli.Cell {
				if iid == testIID {
					return &c
				}
				return nil
			}
			defer func() { hookEntry = old }()
			if _, err := ccattach.Bind("0f6b2c1e-1111-4222-8333-944455556601", ccattach.Entry{
				Name: "bob", InstanceID: testIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: cli.AgyAttachHarness,
			}, "", nil, nil); err != nil {
				t.Fatal(err)
			}
			victim := f.agyProxy(t, tc.extra)
			StartForHookAgy("", testIID)
			st := ccattach.ProxyState(testIID)
			if st == nil {
				t.Fatalf("no live proxy after start; why %q", last.Why)
			}
			pid, _ := intOf(mustGet(st, "pid"))
			if !tc.replace {
				if pid != victim || !alive(victim) {
					t.Fatalf("proxy replaced (pid %d, victim %d alive %v), want kept", pid, victim, alive(victim))
				}
				return
			}
			if pid == victim || !waitGone(victim) {
				t.Fatalf("stale proxy not replaced (pid %d, victim %d)", pid, victim)
			}
			env, _ := os.ReadFile(filepath.Join(f.out, "env.txt"))
			if !strings.Contains("\n"+string(env)+"\n", "\n"+agyattach.EnvHostEnv+"\n") {
				t.Fatalf("new proxy did not get %s: %s", agyattach.EnvHostEnv, env)
			}
		})
	}
}

// TestRunAgyAttachPushUpgradeAndNoChurn verifies the K1 post-reboot push-upgrade flow in RunAgyAttach:
//   - a pull-only MCP-revived proxy (push_env_missing: true) for the same Antigravity host IS replaced
//     and upgraded to push-ready when RunAgyAttach runs with ANTIGRAVITY_LS_ADDRESS + ANTIGRAVITY_CSRF_TOKEN;
//   - ANTIGRAVITY_CSRF_TOKEN goes ONLY to the new proxy's env (never files, logs, argv, or JSON output);
//   - an already push-ready proxy for the same live host is NOT needlessly restarted;
//   - a caller without push env does NOT needlessly churn a running pull-only proxy;
//   - a pull-only proxy owned by a DIFFERENT live Antigravity process is NOT replaced.
func TestRunAgyAttachPushUpgradeAndNoChurn(t *testing.T) {
	const (
		convID     = "0f6b2c1e-1111-4222-8333-944455556601"
		csrfSecret = "secret-csrf-token-never-persist"
	)
	self := cli.Proc(os.Getpid())
	selfHost := agyplugin.HostIdentity{PID: os.Getpid(), Start: self.Start}

	// Start a separate live sleeper process to represent a different live Antigravity host.
	exe, _ := os.Executable()
	otherProc := exec.Command(exe)
	otherProc.Env = append(os.Environ(), helperEnv+"=sleep")
	if err := otherProc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = otherProc.Process.Kill()
		_ = otherProc.Wait()
	})
	var otherStart string
	for i := 0; i < 100 && otherStart == ""; i++ {
		if p := cli.Proc(otherProc.Process.Pid); p != nil && p.Start != "" {
			otherStart = p.Start
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if otherStart == "" {
		t.Fatal("could not read start time of other live host process")
	}

	for _, tc := range []struct {
		name          string
		extra         pyjson.Obj
		callerEnv     bool
		wantReplaced  bool
		wantPushReady bool
	}{
		{
			name: "pull_only_mcp_proxy_upgraded_to_push_ready",
			extra: pyjson.Obj{
				{K: "push_ready", V: false},
				{K: "push_env_missing", V: true},
				{K: "env_host_pid", V: selfHost.PID},
				{K: "env_host_proc_start", V: selfHost.Start},
			},
			callerEnv:     true,
			wantReplaced:  true,
			wantPushReady: true,
		},
		{
			name: "already_push_ready_same_host_kept",
			extra: pyjson.Obj{
				{K: "push_ready", V: true},
				{K: "push_env_missing", V: false},
				{K: "env_host_pid", V: selfHost.PID},
				{K: "env_host_proc_start", V: selfHost.Start},
			},
			callerEnv:     true,
			wantReplaced:  false,
			wantPushReady: true,
		},
		{
			name: "caller_without_push_env_no_churn",
			extra: pyjson.Obj{
				{K: "push_ready", V: false},
				{K: "push_env_missing", V: true},
				{K: "env_host_pid", V: selfHost.PID},
				{K: "env_host_proc_start", V: selfHost.Start},
			},
			callerEnv:     false,
			wantReplaced:  false,
			wantPushReady: false,
		},
		{
			name: "different_live_host_pull_only_kept",
			extra: pyjson.Obj{
				{K: "push_ready", V: false},
				{K: "push_env_missing", V: true},
				{K: "env_host_pid", V: otherProc.Process.Pid},
				{K: "env_host_proc_start", V: otherStart},
			},
			callerEnv:     true,
			wantReplaced:  false,
			wantPushReady: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newStartFix(t, "{}")
			clearProxyEnvVariants(t)
			t.Setenv(agyattach.EnvHostEnv, "")
			if tc.callerEnv {
				t.Setenv("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:4242")
				t.Setenv("ANTIGRAVITY_CSRF_TOKEN", csrfSecret)
			} else {
				t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
				t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
			}
			mockVerifiedAgyHost(t, selfHost, true)

			// Seed stored cell in cells.json so RunAgyAttach finds "bob".
			seedStoredCell(t, f)
			if _, err := ccattach.Bind(convID, ccattach.Entry{
				Name: "bob", InstanceID: testIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: cli.AgyAttachHarness,
			}, "", nil, nil); err != nil {
				t.Fatal(err)
			}

			victim := f.agyProxy(t, tc.extra)
			var out, errOut bytes.Buffer
			rc := RunAgyAttach([]string{"--cell", "bob", "--conversation", convID, "--json"}, &out, &errOut)
			if rc != 0 {
				t.Fatalf("RunAgyAttach rc=%d out=%q err=%q", rc, out.String(), errOut.String())
			}

			var doc map[string]any
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatalf("invalid RunAgyAttach JSON: %v\n%s", err, out.String())
			}
			if doc["state"] != "attached" {
				t.Fatalf("state=%v want attached (%s)", doc["state"], out.String())
			}
			if doc["proxy"] != "starting" && doc["proxy"] != "running" {
				t.Fatalf("unexpected proxy=%v (%s)", doc["proxy"], out.String())
			}
			if doc["push_ready"] != tc.wantPushReady {
				t.Fatalf("push_ready=%v want %v (%s)", doc["push_ready"], tc.wantPushReady, out.String())
			}

			st := ccattach.ProxyState(testIID)
			if st == nil {
				t.Fatalf("no live proxy after RunAgyAttach; why=%q", last.Why)
			}
			pid, _ := intOf(mustGet(st, "pid"))
			if !tc.wantReplaced {
				if pid != victim || !alive(victim) {
					t.Fatalf("proxy replaced (pid %d, victim %d alive %v), want kept", pid, victim, alive(victim))
				}
				return
			}
			if pid == victim || !waitGone(victim) {
				t.Fatalf("pull-only proxy not replaced (pid %d, victim %d)", pid, victim)
			}
			if v, _ := st.Get("push_ready"); v != true {
				t.Fatalf("upgraded proxy state push_ready=%v, want true", v)
			}
			if v, _ := st.Get("push_env_missing"); v != false {
				t.Fatalf("upgraded proxy state push_env_missing=%v, want false", v)
			}

			// Verify env was forwarded to child proxy, and CSRF token never leaked to any file/log/argv/stdout.
			envRaw, err := os.ReadFile(filepath.Join(f.out, "env.txt"))
			if err != nil {
				t.Fatalf("read env.txt: %v", err)
			}
			envNames := "\n" + string(envRaw) + "\n"
			for _, wantEnv := range []string{"ANTIGRAVITY_LS_ADDRESS", "ANTIGRAVITY_CSRF_TOKEN", agyattach.EnvHostEnv} {
				if !strings.Contains(envNames, "\n"+wantEnv+"\n") {
					t.Fatalf("upgraded proxy missing %s in env: %s", wantEnv, envRaw)
				}
			}
			attachDir, _ := ccattach.Dir()
			for _, checkPath := range []string{
				filepath.Join(attachDir, "cells", testIID+".json"),
				filepath.Join(ccattach.ProxyDirOf(attachDir, testIID), proxyLogName),
				filepath.Join(f.out, "argv.txt"),
			} {
				raw, _ := os.ReadFile(checkPath)
				if strings.Contains(string(raw), csrfSecret) {
					t.Fatalf("SECURITY VIOLATION: ANTIGRAVITY_CSRF_TOKEN leaked to %s", checkPath)
				}
			}
			if strings.Contains(out.String(), csrfSecret) || strings.Contains(errOut.String(), csrfSecret) {
				t.Fatalf("SECURITY VIOLATION: ANTIGRAVITY_CSRF_TOKEN leaked to CLI output")
			}
		})
	}
}

// TestRunAgyAttachUpgradePreservesQueuedInboxMessages proves that peer messages queued in the
// per-cell inbox before a pull->push proxy replacement survive the upgrade with zero loss or duplication.
func TestRunAgyAttachUpgradePreservesQueuedInboxMessages(t *testing.T) {
	const convID = "0f6b2c1e-1111-4222-8333-944455556601"
	self := cli.Proc(os.Getpid())
	selfHost := agyplugin.HostIdentity{PID: os.Getpid(), Start: self.Start}

	f := newStartFix(t, "{}")
	clearProxyEnvVariants(t)
	t.Setenv(agyattach.EnvHostEnv, "")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:4242")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf-preserve-inbox-test")
	mockVerifiedAgyHost(t, selfHost, true)
	seedStoredCell(t, f)

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ccattach.Bind(convID, ccattach.Entry{
		Name: "bob", InstanceID: testIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: cli.AgyAttachHarness,
	}, "", nil, nil); err != nil {
		t.Fatal(err)
	}

	// Seed queued inbox messages while the old pull-only proxy is running.
	storeBefore := agyattach.NewStore(attachDir, testIID)
	ref1, err := storeBefore.Put(agyattach.StoredMessage{
		MsgID: "msg-queued-001", From: "alice", To: "bob", Mesh: "gotest-isl",
		ReceivedAt: "2026-12-25T01:00:00Z", Body: "hello before push upgrade 1",
	})
	if err != nil {
		t.Fatalf("store.Put msg 1: %v", err)
	}
	ref2, err := storeBefore.Put(agyattach.StoredMessage{
		MsgID: "msg-queued-002", From: "carol", To: "bob", Mesh: "gotest-isl",
		ReceivedAt: "2026-12-25T01:00:05Z", Body: "hello before push upgrade 2",
	})
	if err != nil {
		t.Fatalf("store.Put msg 2: %v", err)
	}

	victim := f.agyProxy(t, pyjson.Obj{
		{K: "push_ready", V: false},
		{K: "push_env_missing", V: true},
		{K: "env_host_pid", V: selfHost.PID},
		{K: "env_host_proc_start", V: selfHost.Start},
	})

	var out, errOut bytes.Buffer
	rc := RunAgyAttach([]string{"--cell", "bob", "--conversation", convID, "--json"}, &out, &errOut)
	if rc != 0 {
		t.Fatalf("RunAgyAttach rc=%d out=%q err=%q", rc, out.String(), errOut.String())
	}
	st := ccattach.ProxyState(testIID)
	if st == nil {
		t.Fatalf("no live proxy after upgrade")
	}
	newPID, _ := intOf(mustGet(st, "pid"))
	if newPID == victim || !waitGone(victim) {
		t.Fatalf("pull-only proxy not replaced (pid %d, victim %d)", newPID, victim)
	}

	// Re-open the store after replacement and verify both queued messages survived intact without loss or duplication.
	storeAfter := agyattach.NewStore(attachDir, testIID)
	summaries := storeAfter.StatusSummaries(10)
	if len(summaries) != 2 {
		t.Fatalf("queued inbox count after upgrade = %d, want 2 (%+v)", len(summaries), summaries)
	}
	m1, err := storeAfter.ReadMessage(ref1)
	if err != nil || m1.MsgID != "msg-queued-001" || m1.Body != "hello before push upgrade 1" || m1.From != "alice" {
		t.Fatalf("msg 1 corrupted/lost after upgrade: msg=%+v err=%v", m1, err)
	}
	m2, err := storeAfter.ReadMessage(ref2)
	if err != nil || m2.MsgID != "msg-queued-002" || m2.Body != "hello before push upgrade 2" || m2.From != "carol" {
		t.Fatalf("msg 2 corrupted/lost after upgrade: msg=%+v err=%v", m2, err)
	}
	// Deduplication preserved: re-putting the same MsgID does not create a duplicate.
	if _, err := storeAfter.Put(agyattach.StoredMessage{
		MsgID: "msg-queued-001", From: "alice", To: "bob", Mesh: "gotest-isl",
		ReceivedAt: "2026-12-25T01:00:00Z", Body: "hello before push upgrade 1",
	}); err != nil {
		t.Fatalf("re-put dedup check: %v", err)
	}
	if summaries2 := storeAfter.StatusSummaries(10); len(summaries2) != 2 {
		t.Fatalf("dedup failed after upgrade: len=%d", len(summaries2))
	}
}

// TestStopForeignInDirFallsBackToAuthenticatedHTTPShutdown proves that when TerminateProcess /
// signalOne is denied (e.g. hardened Windows proxy DACL), stopForeignInDir cleanly shuts down
// the proxy via authenticated POST /v1/shutdown.
func TestStopForeignInDirFallsBackToAuthenticatedHTTPShutdown(t *testing.T) {
	f := newStartFix(t, "{}")
	d, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	const tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Start a sleeper process that we will terminate from the authenticated /v1/shutdown handler.
	exe, _ := os.Executable()
	c := exec.Command(exe, "--mesh-cell", testIID)
	c.Env = append(os.Environ(), helperEnv+"=sleep")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = c.Wait(); close(done) }()
	t.Cleanup(func() {
		_ = c.Process.Kill()
		<-done
	})
	var start string
	for i := 0; i < 100 && start == ""; i++ {
		if p := cli.Proc(c.Process.Pid); p != nil && p.Start != "" {
			start = p.Start
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if start == "" {
		t.Fatal("could not read sleeper proc_start")
	}

	var gotShutdown atomic.Bool
	stateFile := filepath.Join(d, "cells", testIID+".json")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/shutdown" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+tok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gotShutdown.Store(true)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
		go func() {
			time.Sleep(10 * time.Millisecond)
			_ = os.Remove(stateFile)
			_ = c.Process.Kill()
		}()
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	port := ln.Addr().(*net.TCPAddr).Port
	st := pyjson.Obj{
		{K: "v", V: 1}, {K: "pid", V: c.Process.Pid}, {K: "proc_start", V: start},
		{K: "port", V: port}, {K: "token", V: tok},
		{K: "cell", V: "bob"}, {K: "instance_id", V: testIID},
		{K: "agy_attach", V: true},
	}
	if err := os.MkdirAll(filepath.Dir(stateFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stateFile, []byte(pyjson.Dumps(st)), 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate Windows hardened DACL rejecting TerminateProcess.
	origSig := signalOne
	var sigCalls atomic.Int32
	signalOne = func(pid int, st string) string {
		sigCalls.Add(1)
		return "Access is denied."
	}
	t.Cleanup(func() { signalOne = origSig })

	stopForeignInDir(d, cli.Obj(st), testIID)

	if !gotShutdown.Load() {
		t.Fatal("stopForeignInDir did not call authenticated POST /v1/shutdown")
	}
	if sigCalls.Load() != 0 {
		t.Fatalf("signalOne called %d times despite graceful HTTP shutdown succeeding", sigCalls.Load())
	}
	if !waitGone(c.Process.Pid) {
		t.Fatal("proxy did not exit after authenticated HTTP shutdown")
	}
	if ccattach.ProxyStateInDir(d, testIID) != nil {
		t.Fatal("proxy state file still present after authenticated HTTP shutdown")
	}
	_ = f
}

// TestAgyHooksAndMCPReplaceStaleProxy verifies end-to-end that Antigravity hooks
// (RunSessionStart, RunPreInvocation) and MCP startup (ServeMCP -> reviveBoundAgyProxyOnStart)
// replace the cell's own stale running agy-attach proxy under the same conditions as attach,
// leave a healthy proxy untouched, and never touch another cell's proxy.
func TestAgyHooksAndMCPReplaceStaleProxy(t *testing.T) {
	self := cli.Proc(os.Getpid())
	selfHost := agyplugin.HostIdentity{PID: os.Getpid(), Start: self.Start}
	const convID = "0f6b2c1e-1111-4222-8333-944455556601"
	const otherIID = "ins_8888888888888888888888888888888"

	type entryPoint struct {
		name string
		run  func(t *testing.T, attachDir string, host agyplugin.HostIdentity, expectReplace bool, victim int)
	}
	entries := []entryPoint{
		{
			name: "RunSessionStart",
			run: func(t *testing.T, attachDir string, host agyplugin.HostIdentity, _ bool, _ int) {
				payload := `{"conversation_id":"` + convID + `","antigravity_version":"2.39.0"}`
				if rc := agyplugin.RunSessionStart(attachDir, host, strings.NewReader(payload)); rc != 0 {
					t.Fatalf("RunSessionStart rc=%d", rc)
				}
			},
		},
		{
			name: "RunPreInvocation",
			run: func(t *testing.T, attachDir string, host agyplugin.HostIdentity, _ bool, _ int) {
				payload := `{"conversationId":"` + convID + `","rootConversationId":"` + convID + `","antigravity_version":"2.39.0"}`
				if rc := agyplugin.RunPreInvocation(attachDir, host, strings.NewReader(payload)); rc != 0 {
					t.Fatalf("RunPreInvocation rc=%d", rc)
				}
			},
		},
		{
			name: "reviveBoundAgyProxyOnStart",
			run: func(t *testing.T, attachDir string, host agyplugin.HostIdentity, expectReplace bool, victim int) {
				inR, inW := io.Pipe()
				done := make(chan error, 1)
				go func() {
					done <- agyplugin.ServeMCP(inR, io.Discard, agyplugin.MCPOpts{
						AttachDir: attachDir,
						Host:      host,
					})
				}()
				if expectReplace {
					deadline := time.Now().Add(5 * time.Second)
					for time.Now().Before(deadline) {
						if st := ccattach.ProxyState(testIID); st != nil {
							if pid, _ := intOf(mustGet(st, "pid")); pid != victim {
								break
							}
						}
						time.Sleep(25 * time.Millisecond)
					}
				} else {
					time.Sleep(150 * time.Millisecond)
				}
				_ = inW.Close()
				if err := <-done; err != nil {
					t.Fatalf("ServeMCP: %v", err)
				}
			},
		},
	}

	cases := []struct {
		name      string
		extra     pyjson.Obj
		callerEnv bool
		replace   bool
		withOther bool
	}{
		{
			name:      "stale_dead_env_host_replaced_and_other_cell_untouched",
			extra:     pyjson.Obj{{K: "push_env_missing", V: false}, {K: "env_host_pid", V: 999999}, {K: "env_host_proc_start", V: "1"}},
			replace:   true,
			withOther: true,
		},
		{
			name:      "stale_push_env_missing_upgraded",
			extra:     pyjson.Obj{{K: "push_env_missing", V: true}, {K: "env_host_pid", V: os.Getpid()}, {K: "env_host_proc_start", V: self.Start}},
			callerEnv: true,
			replace:   true,
		},
		{
			name:      "healthy_own_proxy_untouched",
			extra:     pyjson.Obj{{K: "push_env_missing", V: false}, {K: "env_host_pid", V: os.Getpid()}, {K: "env_host_proc_start", V: self.Start}},
			callerEnv: true,
			replace:   false,
		},
		{
			name:      "other_live_host_push_missing_untouched",
			extra:     pyjson.Obj{{K: "push_env_missing", V: true}, {K: "env_host_pid", V: os.Getpid()}, {K: "env_host_proc_start", V: self.Start + "-other"}},
			callerEnv: true,
			replace:   false,
		},
		{
			name:      "other_harness_proxy_untouched",
			extra:     pyjson.Obj{{K: "push_env_missing", V: true}, {K: "env_host_pid", V: 999999}, {K: "env_host_proc_start", V: "1"}},
			callerEnv: true,
			replace:   false,
		},
	}

	for _, ep := range entries {
		for _, tc := range cases {
			t.Run(ep.name+"/"+tc.name, func(t *testing.T) {
				f := newStartFix(t, "{}")
				clearProxyEnvVariants(t)
				t.Setenv(agyattach.EnvHostEnv, "")
				if tc.callerEnv {
					t.Setenv("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:4242")
					t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf")
				} else {
					t.Setenv("ANTIGRAVITY_LS_ADDRESS", "")
					t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "")
				}

				origStart := agyplugin.StartProxyFunc
				agyplugin.StartProxyFunc = StartForHookAgy
				t.Cleanup(func() { agyplugin.StartProxyFunc = origStart })

				oldHost := resolveAgyEnvHost
				resolveAgyEnvHost = func() (agyplugin.HostIdentity, bool) {
					return selfHost, true
				}
				t.Cleanup(func() { resolveAgyEnvHost = oldHost })

				c := f.cell
				oldEntry := hookEntry
				hookEntry = func(iid string) *cli.Cell {
					if iid == testIID {
						return &c
					}
					return nil
				}
				t.Cleanup(func() { hookEntry = oldEntry })

				attachDir, err := ccattach.Dir()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ccattach.Bind(convID, ccattach.Entry{
					Name: "bob", InstanceID: testIID, MeshID: hookMeshID, MeshName: "gotest-isl", Harness: cli.AgyAttachHarness,
				}, "", nil, nil); err != nil {
					t.Fatal(err)
				}

				// For other_live_host_push_missing_untouched, keep the other host alive by using a real live child pid.
				extra := append(pyjson.Obj{}, tc.extra...)
				if tc.name == "other_live_host_push_missing_untouched" {
					otherHostPID := f.agyProxyForCell(t, otherIID, "other", pyjson.Obj{{K: "push_env_missing", V: false}})
					otherProc := cli.Proc(otherHostPID)
					extra = pyjson.Obj{
						{K: "push_env_missing", V: true},
						{K: "env_host_pid", V: otherHostPID},
						{K: "env_host_proc_start", V: otherProc.Start},
					}
				}

				victim := f.agyProxy(t, extra)
				if tc.name == "other_harness_proxy_untouched" {
					// Flip agy_attach to false to represent another harness's live proxy (§41.J.1).
					sf := filepath.Join(attachDir, "cells", testIID+".json")
					raw, err := os.ReadFile(sf)
					if err != nil {
						t.Fatal(err)
					}
					updated := strings.Replace(string(raw), `"agy_attach": true`, `"agy_attach": false`, 1)
					if updated == string(raw) {
						t.Fatalf("failed to flip agy_attach in %s", string(raw))
					}
					if err := os.WriteFile(sf, []byte(updated), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				var otherVictim int
				if tc.withOther {
					otherVictim = f.agyProxyForCell(t, otherIID, "other", pyjson.Obj{
						{K: "push_env_missing", V: false},
						{K: "env_host_pid", V: 999999},
						{K: "env_host_proc_start", V: "1"},
					})
				}

				ep.run(t, attachDir, selfHost, tc.replace, victim)

				st := ccattach.ProxyState(testIID)
				if st == nil {
					t.Fatalf("no live proxy for %s after %s; why %q", testIID, ep.name, last.Why)
				}
				pid, _ := intOf(mustGet(st, "pid"))
				if tc.replace {
					if pid == victim || !waitGone(victim) {
						t.Fatalf("%s did not replace stale proxy (pid %d, victim %d)", ep.name, pid, victim)
					}
					env, _ := os.ReadFile(filepath.Join(f.out, "env.txt"))
					if !strings.Contains("\n"+string(env)+"\n", "\n"+agyattach.EnvHostEnv+"\n") {
						t.Fatalf("new proxy did not get %s: %s", agyattach.EnvHostEnv, env)
					}
				} else {
					if pid != victim || !alive(victim) {
						t.Fatalf("%s replaced non-stale proxy (pid %d, victim %d alive %v), want untouched", ep.name, pid, victim, alive(victim))
					}
				}
				if otherVictim != 0 {
					otherSt := ccattach.ProxyState(otherIID)
					if otherSt == nil {
						t.Fatalf("other cell's proxy state disappeared after %s", ep.name)
					}
					otherPID, _ := intOf(mustGet(otherSt, "pid"))
					if otherPID != otherVictim || !alive(otherVictim) {
						t.Fatalf("%s touched another cell's proxy (pid %d, want %d alive %v)", ep.name, otherPID, otherVictim, alive(otherVictim))
					}
				}
			})
		}
	}
}
