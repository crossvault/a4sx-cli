package ccplugin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func setupCCReviveFixture(t *testing.T, bind bool) (attachDir, iid string, host HostIdentity) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", home)
	t.Setenv("LOCALAPPDATA", home)

	myStart := cli.Proc(os.Getpid()).Start
	if myStart == "" || myStart == "0" {
		myStart = "12345"
	}
	host = HostIdentity{PID: os.Getpid(), Start: myStart}
	origHost := findHostFunc
	findHostFunc = func() (HostIdentity, bool) { return host, true }
	t.Cleanup(func() { findHostFunc = origHost })

	d, err := EnsureAttachDir()
	if err != nil {
		t.Fatalf("EnsureAttachDir: %v", err)
	}
	iid = "ins_CCRevive0001"
	if bind {
		const sid = "cc-sess-revive-1"
		payload := `{"session_id":"` + sid + `","source":"startup","cwd":"` + strings.ReplaceAll(home, `\`, `\\`) + `"}`
		var out bytes.Buffer
		if rc := RunHook([]string{"session-start"}, strings.NewReader(payload), &out); rc != 0 {
			t.Fatalf("session-start rc=%d", rc)
		}
		cell := ccattach.Entry{Name: "alpha", InstanceID: iid, MeshID: "msh_0123456789abcdef0123456789abcdef", MeshName: "Team"}
		if _, err := ccattach.Bind(sid, cell, home, &ccattach.Host{Pid: host.PID, Start: host.Start}, nil); err != nil {
			t.Fatalf("ccattach.Bind: %v", err)
		}
	}
	return d, iid, host
}

func writeCCCellFile(t *testing.T, attachDir, iid string, host HostIdentity, port int) {
	t.Helper()
	cells := filepath.Join(attachDir, "cells")
	if err := os.MkdirAll(cells, 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"v":           1,
		"pid":         host.PID,
		"proc_start":  host.Start,
		"port":        port,
		"token":       strings.Repeat("a", 64),
		"cell":        "alpha",
		"instance_id": iid,
		"mesh_id":     "msh_0123456789abcdef0123456789abcdef",
	})
	if err := os.WriteFile(filepath.Join(cells, iid+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCCMCPAutoRevivesDeadProxyOnStartup(t *testing.T) {
	t.Run("bound_dead_proxy_revives_on_initialize_without_tool_call", func(t *testing.T) {
		_, iid, _ := setupCCReviveFixture(t, true)
		var calls atomic.Int32
		var revivedIID atomic.Value
		entered := make(chan struct{})
		release := make(chan struct{})
		revived := make(chan struct{})

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		serveDone := make(chan int, 1)
		go func() {
			serveDone <- serveMCPWithRevive(inR, outW, func(ctx context.Context, gotIID string) error {
				calls.Add(1)
				revivedIID.Store(gotIID)
				close(entered)
				<-release
				close(revived)
				return nil
			})
			_ = outW.Close()
		}()

		<-entered
		br := bufio.NewReader(outR)
		readID := func(wantID int) {
			t.Helper()
			line, err := br.ReadBytes('\n')
			if err != nil {
				t.Fatalf("read reply %d: %v", wantID, err)
			}
			var resp map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(line), &resp); err != nil {
				t.Fatalf("decode reply %d: %v", wantID, err)
			}
			if int(resp["id"].(float64)) != wantID {
				t.Fatalf("reply id = %v, want %d", resp["id"], wantID)
			}
		}
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`+"\n")
		readID(1)
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
		readID(2)

		close(release)
		<-revived
		_ = inW.Close()
		if rc := <-serveDone; rc != 0 {
			t.Fatalf("serveMCPWithRevive rc = %d, want 0", rc)
		}
		if calls.Load() != 1 {
			t.Fatalf("startup revive calls = %d, want 1", calls.Load())
		}
		if got, _ := revivedIID.Load().(string); got != iid {
			t.Fatalf("revived iid = %q, want %q", got, iid)
		}
	})

	t.Run("live_stopped_and_unbound_zero_spawns_on_startup", func(t *testing.T) {
		// 1. Live proxy -> 0 spawns.
		attachDir, iid, host := setupCCReviveFixture(t, true)
		writeCCCellFile(t, attachDir, iid, host, 45201)
		var liveCalls atomic.Int32
		var out bytes.Buffer
		if rc := serveMCPWithRevive(
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n"),
			&out,
			func(context.Context, string) error { liveCalls.Add(1); return nil },
		); rc != 0 {
			t.Fatalf("live rc=%d", rc)
		}
		if liveCalls.Load() != 0 {
			t.Fatalf("live proxy triggered %d startup revivals, want 0", liveCalls.Load())
		}

		// 2. Stopped sentinel -> 0 spawns.
		stopDir, stopIID, _ := setupCCReviveFixture(t, true)
		stopPath := filepath.Join(ccattach.ProxyDirOf(stopDir, stopIID), "stopped")
		if err := os.MkdirAll(filepath.Dir(stopPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stopPath, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stopCalls atomic.Int32
		out.Reset()
		if rc := serveMCPWithRevive(
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n"),
			&out,
			func(context.Context, string) error { stopCalls.Add(1); return nil },
		); rc != 0 {
			t.Fatalf("stopped rc=%d", rc)
		}
		if stopCalls.Load() != 0 {
			t.Fatalf("stopped cell triggered %d startup revivals, want 0", stopCalls.Load())
		}

		// 3. Unbound host -> 0 spawns.
		setupCCReviveFixture(t, false)
		var unboundCalls atomic.Int32
		out.Reset()
		if rc := serveMCPWithRevive(
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n"),
			&out,
			func(context.Context, string) error { unboundCalls.Add(1); return nil },
		); rc != 0 {
			t.Fatalf("unbound rc=%d", rc)
		}
		if unboundCalls.Load() != 0 {
			t.Fatalf("unbound host triggered %d startup revivals, want 0", unboundCalls.Load())
		}
	})

	t.Run("startup_and_tool_call_coalesce_and_status_succeeds", func(t *testing.T) {
		attachDir, iid, host := setupCCReviveFixture(t, true)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/peers":
				_, _ = w.Write([]byte(`{"peers":["bob"]}`))
			case "/v1/status":
				_, _ = w.Write([]byte(`{"mesh":"up"}`))
			default:
				w.WriteHeader(404)
			}
		}))
		t.Cleanup(srv.Close)
		port := srv.Listener.Addr().(*net.TCPAddr).Port

		var calls atomic.Int32
		entered := make(chan struct{})
		release := make(chan struct{})

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		serveDone := make(chan int, 1)
		go func() {
			serveDone <- serveMCPWithRevive(inR, outW, func(ctx context.Context, gotIID string) error {
				if calls.Add(1) == 1 {
					close(entered)
					<-release
					writeCCCellFile(t, attachDir, gotIID, host, port)
				}
				return nil
			})
			_ = outW.Close()
		}()

		<-entered
		_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{}}}`+"\n")
		time.Sleep(25 * time.Millisecond)
		close(release)

		br := bufio.NewReader(outR)
		line, err := br.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read status reply: %v", err)
		}
		var resp map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(line), &resp); err != nil {
			t.Fatalf("decode reply: %v", err)
		}
		res := resp["result"].(map[string]any)
		if res["isError"] == true {
			t.Fatalf("expected non-error status after coalesced revive, got %v", res)
		}
		text := res["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(text, "alpha") {
			t.Fatalf("unexpected status text after revive: %q", text)
		}
		_ = inW.Close()
		if rc := <-serveDone; rc != 0 {
			t.Fatalf("serveMCPWithRevive rc=%d, want 0", rc)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("coalesced revive calls = %d, want 1 (iid=%s)", got, iid)
		}
	})
}

func TestCCMCPSendRevivesOnRefusedAndNeverRepeats(t *testing.T) {
	attachDir, iid, host := setupCCReviveFixture(t, true)
	origStart := StartProxyFunc
	t.Cleanup(func() { StartProxyFunc = origStart })

	serve := func(reply func(http.ResponseWriter)) (int, *atomic.Int32) {
		var posts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/send" {
				posts.Add(1)
			}
			reply(w)
		}))
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().(*net.TCPAddr).Port, &posts
	}

	goodPort, goodPosts := serve(func(w http.ResponseWriter) { _, _ = w.Write([]byte(`{"ok":true}`)) })
	var starts atomic.Int32
	StartProxyFunc = func(gotIID string) {
		if gotIID == iid {
			starts.Add(1)
			writeCCCellFile(t, attachDir, iid, host, goodPort)
		}
	}

	// 1. Written request that drops or returns 500 must NEVER trigger revive/repeat.
	for name, reply := range map[string]func(http.ResponseWriter){
		"RemoteDisconnected": func(http.ResponseWriter) { panic(http.ErrAbortHandler) },
		"HTTP 500":           func(w http.ResponseWriter) { w.WriteHeader(500) },
	} {
		port, posts := serve(reply)
		writeCCCellFile(t, attachDir, iid, host, port)
		var out bytes.Buffer
		req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_message","arguments":{"to":"bob","text":"ping"}}}` + "\n"
		if rc := RunMCP(strings.NewReader(req), &out); rc != 0 {
			t.Fatalf("%s RunMCP rc=%d", name, rc)
		}
		var resp map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
			t.Fatalf("%s decode: %v", name, err)
		}
		res := resp["result"].(map[string]any)
		if res["isError"] != true {
			t.Fatalf("%s expected isError=true, got %v", name, res)
		}
		if posts.Load() != 1 || goodPosts.Load() != 0 || starts.Load() != 0 {
			t.Fatalf("%s: posts=%d goodPosts=%d starts=%d; want 1, 0, 0", name, posts.Load(), goodPosts.Load(), starts.Load())
		}
	}

	// 2. Connection refused (never written) revives once via StartProxyFunc and sends once.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	writeCCCellFile(t, attachDir, iid, host, deadPort)

	var out bytes.Buffer
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_message","arguments":{"to":"bob","text":"ping"}}}` + "\n"
	if rc := RunMCP(strings.NewReader(req), &out); rc != 0 {
		t.Fatalf("refused RunMCP rc=%d", rc)
	}
	var resp map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
		t.Fatalf("refused decode: %v", err)
	}
	res := resp["result"].(map[string]any)
	if res["isError"] == true {
		t.Fatalf("refused expected success after revive, got %v", res)
	}
	if goodPosts.Load() != 1 || starts.Load() != 1 {
		t.Fatalf("refused: goodPosts=%d starts=%d; want 1, 1", goodPosts.Load(), starts.Load())
	}

	// 3. Cooldown prevents storm on failing revive across multiple tool calls.
	attachDir2, _, _ := setupCCReviveFixture(t, true)
	_ = attachDir2
	var failCalls atomic.Int32
	out.Reset()
	reqs := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{}}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"status","arguments":{}}}` + "\n"
	if rc := serveMCPWithRevive(strings.NewReader(reqs), &out, func(context.Context, string) error {
		failCalls.Add(1)
		return errors.New("broken_setup")
	}); rc != 0 {
		t.Fatalf("cooldown RunMCP rc=%d", rc)
	}
	if got := failCalls.Load(); got != 1 {
		t.Fatalf("failCalls = %d, want 1 (cooldown prevents storm)", got)
	}
}
