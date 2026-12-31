package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func testCellSnapshot(name, meshID, meshName, iid, harness, localState string, ps *status.ProxyStatus, liveSession bool) status.Snapshot {
	snap := status.Snapshot{
		At:   time.Now().Unix(),
		Host: "workstation-1",
		Me:   map[string]any{"ok": true, "user": map[string]any{"id": "u1"}},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        name,
					"mesh_id":     meshID,
					"mesh_name":   meshName,
					"instance_id": iid,
					"harness":     harness,
					"local":       map[string]any{"state": localState},
				},
			},
		},
		Proxies: map[string]status.ProxyStatus{},
	}
	if ps != nil {
		snap.Proxies[name] = *ps
	}
	if liveSession {
		snap.Sessions = []status.Session{
			{SessionID: "sess-1", Harness: harness, Cell: name, Mesh: meshID, InstanceID: iid, Live: true},
		}
	}
	return snap
}

func TestReconnectWatcherRestartBackOnlineOnce(t *testing.T) {
	now := time.Date(2026, 12, 26, 13, 40, 0, 0, time.UTC)
	w := newReconnectWatcher(t.TempDir(), 60*time.Second, func() time.Time { return now })

	onlinePS := &status.ProxyStatus{
		Cell: "design", InstanceID: "ins_Design01", MeshID: "mesh-1", MeshName: "Studio",
		Reachable: true, Bound: true, Mesh: "up", Harness: "chatgpt", UnreadCount: 0,
		StartedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
	}
	// Baseline online -> never notifies on app startup.
	if n := w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "running", onlinePS, true)); n != nil {
		t.Fatalf("baseline snapshot must not emit notice, got %+v", n)
	}

	// User closes ChatGPT -> program_closed.
	now = now.Add(2 * time.Minute)
	if n := w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "stopped", nil, false)); n != nil {
		t.Fatalf("program_closed transition must not emit back-online notice, got %+v", n)
	}
	view := w.View()
	if len(view.Cells) != 1 || view.Cells[0].State != CellStateProgramClosed {
		t.Fatalf("want program_closed, got %+v", view.Cells)
	}
	if !strings.Contains(view.Cells[0].StateText, "ChatGPT is closed") {
		t.Fatalf("expected ChatGPT closed wording, got %q", view.Cells[0].StateText)
	}

	// ChatGPT starts again, proxy not yet connected -> running_disconnected (local.state not "running").
	now = now.Add(30 * time.Second)
	if n := w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "", nil, true)); n != nil {
		t.Fatalf("early running_disconnected must not time out before 60s, got %+v", n)
	}
	if got := w.View().Cells[0].State; got != CellStateRunningDisconnected {
		t.Fatalf("want running_disconnected, got %s", got)
	}

	// Proxy connects 20s later with 1 waiting message -> ONE-SHOT notice!
	now = now.Add(20 * time.Second)
	backPS := *onlinePS
	backPS.UnreadCount = 1
	n := w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "running", &backPS, true))
	if n == nil {
		t.Fatal("expected back-online notice after restart")
	}
	wantMsg := "«design» is back online · 1 message waiting"
	if n.Kind != "back_online" || n.Message != wantMsg {
		t.Fatalf("got notice %+v, want kind=back_online msg=%q", n, wantMsg)
	}

	// Polling again while staying online must NOT duplicate.
	now = now.Add(10 * time.Second)
	if dup := w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "running", &backPS, true)); dup != nil {
		t.Fatalf("expected no duplicate notice on subsequent online poll, got %+v", dup)
	}

	// Check pull-only copyable sentence (Point 5).
	cell := w.View().Cells[0]
	if !cell.PullOnly || cell.CopyPrompt != "Read my a4sx messages and answer them." {
		t.Fatalf("expected ChatGPT pull-only copy prompt, got %+v", cell)
	}
	if cell.CopyLabel != "Copy: Read my a4sx messages and answer them." {
		t.Fatalf("unexpected CopyLabel: %q", cell.CopyLabel)
	}
}

func TestReconnectWatcherTimeoutAndConnectAgain(t *testing.T) {
	now := time.Date(2026, 12, 26, 13, 40, 0, 0, time.UTC)
	dir := t.TempDir()
	w := newReconnectWatcher(dir, 60*time.Second, func() time.Time { return now })

	onlinePS := &status.ProxyStatus{
		Cell: "design", InstanceID: "ins_Design01", MeshID: "msh_Studio01", MeshName: "Studio",
		Reachable: true, Bound: true, Mesh: "up", Harness: "chatgpt",
	}
	w.Observe(testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "running", onlinePS, true))

	// Program closes then restarts without proxy reconnecting.
	now = now.Add(5 * time.Second)
	w.Observe(testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "stopped", nil, false))

	now = now.Add(5 * time.Second)
	if n := w.Observe(testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "", nil, true)); n != nil {
		t.Fatalf("unexpected early notice: %+v", n)
	}

	// At +59s still no timeout.
	now = now.Add(59 * time.Second)
	if n := w.Observe(testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "", nil, true)); n != nil {
		t.Fatalf("timeout fired too early at 59s: %+v", n)
	}

	// At +60s fires ONCE with "didn't come back" + one-sentence reason + Connect again.
	now = now.Add(1 * time.Second)
	n := w.Observe(testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "", nil, true))
	if n == nil || n.Kind != "timeout" {
		t.Fatalf("expected timeout notice at 60s, got %+v", n)
	}
	if n.Message != "«design» didn't come back" {
		t.Fatalf("unexpected timeout message: %q", n.Message)
	}
	if !n.CanReconnect || n.ActionLabel != "Connect again" || n.Reason == "" {
		t.Fatalf("expected CanReconnect+ActionLabel+Reason, got %+v", n)
	}

	// No duplicate at +90s.
	now = now.Add(30 * time.Second)
	if dup := w.Observe(testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "", nil, true)); dup != nil {
		t.Fatalf("expected no duplicate timeout notice, got %+v", dup)
	}

	// Wire UI.ReconnectCell and verify clicking Connect again triggers reconnect and re-arms timer.
	called := false
	u := &UI{
		prefsDir:  dir,
		reconnect: w,
		reconnectCellFn: func(target status.CellTarget) status.ActionResult {
			called = true
			if target.Name != "design" || target.MeshID != "msh_Studio01" {
				t.Errorf("unexpected reconnect target: %+v", target)
			}
			return status.ActionResult{OK: true, Status: status.ActionStatusOK, Cell: target.Name}
		},
	}
	res := u.ReconnectCell("design", "msh_Studio01", "ins_Design01")
	if !called || !res.OK {
		t.Fatalf("Connect again did not invoke reconnect handler: called=%v res=%+v", called, res)
	}
	// When cell now comes online, back-online notice fires once.
	now = now.Add(2 * time.Second)
	back := w.Observe(testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "running", onlinePS, true))
	if back == nil || back.Kind != "back_online" || back.Message != "«design» is back online" {
		t.Fatalf("expected back_online after Connect again, got %+v", back)
	}
}

func TestReconnectWatcherMultipleCellsCombinedIntoOneLine(t *testing.T) {
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	w := newReconnectWatcher(t.TempDir(), 60*time.Second, func() time.Time { return now })

	makeSnap := func(online bool, waitA, waitB int) status.Snapshot {
		proxies := map[string]status.ProxyStatus{}
		st := "stopped"
		if online {
			st = "running"
			proxies["design"] = status.ProxyStatus{Cell: "design", InstanceID: "ins_Design01", Reachable: true, Bound: true, Mesh: "up", Harness: "chatgpt", UnreadCount: waitA}
			proxies["coder"] = status.ProxyStatus{Cell: "coder", InstanceID: "ins_Coder002", Reachable: true, Bound: true, Mesh: "up", Harness: "claude", UnreadCount: waitB}
		}
		return status.Snapshot{
			At: now.Unix(),
			Me: map[string]any{"ok": true},
			Cells: map[string]any{
				"cells": []any{
					map[string]any{"name": "design", "instance_id": "ins_Design01", "harness": "chatgpt", "local": map[string]any{"state": st}},
					map[string]any{"name": "coder", "instance_id": "ins_Coder002", "harness": "claude", "local": map[string]any{"state": st}},
				},
			},
			Proxies: proxies,
		}
	}

	w.Observe(makeSnap(true, 0, 0))
	now = now.Add(5 * time.Second)
	w.Observe(makeSnap(false, 0, 0))
	now = now.Add(10 * time.Second)
	n := w.Observe(makeSnap(true, 1, 2))
	if n == nil || n.Kind != "back_online" {
		t.Fatalf("expected combined back_online notice, got %+v", n)
	}
	want := "«coder» and «design» are back online · 3 messages waiting"
	if n.Message != want {
		t.Fatalf("got %q, want %q", n.Message, want)
	}
}

func TestReconnectWatcherFourStatesAndUnknown(t *testing.T) {
	now := time.Date(2026, 12, 26, 13, 49, 0, 0, time.UTC)
	w := newReconnectWatcher(t.TempDir(), 60*time.Second, func() time.Time { return now })

	snap := status.Snapshot{
		At: now.Unix(),
		Me: map[string]any{"ok": true},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "one", "instance_id": "ins_One00001", "harness": "claude", "mesh_name": "Studio", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "two", "instance_id": "ins_Two00002", "harness": "chatgpt", "local": map[string]any{"state": "stopped"}},
				map[string]any{"name": "three", "instance_id": "ins_Three003", "harness": "codex", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "four", "instance_id": "ins_Four0004", "harness": "grok", "local": map[string]any{"state": "running"}},
			},
		},
		Proxies: map[string]status.ProxyStatus{
			"one":   {Cell: "one", InstanceID: "ins_One00001", MeshName: "Studio", Reachable: true, Bound: true, Mesh: "up", Harness: "claude", UnreadCount: 1},
			"three": {Cell: "three", InstanceID: "ins_Three003", Reachable: true, Bound: false, Mesh: "up", Harness: "codex"},
		},
		Errors: map[string]string{},
	}
	w.Observe(snap)
	byName := map[string]ReconnectCellView{}
	for _, c := range w.View().Cells {
		byName[c.CellName] = c
	}
	if byName["one"].State != CellStateOnline {
		t.Fatalf("one state=%s", byName["one"].State)
	}
	if byName["one"].StatusLine != "a4sx · online in Studio · 1 waiting" {
		t.Fatalf("unexpected Claude status line: %q", byName["one"].StatusLine)
	}
	if byName["two"].State != CellStateProgramClosed || byName["two"].StateWord != "its program is closed" {
		t.Fatalf("two got %+v", byName["two"])
	}
	if byName["three"].State != CellStateRunningDisconnected || byName["three"].StateWord != "running but not connected" {
		t.Fatalf("three got %+v", byName["three"])
	}
	if byName["four"].State != CellStateUnknown {
		t.Fatalf("four got %+v", byName["four"])
	}
	// Verify all 6 programs in capabilities table and ChatGPT honesty.
	caps := StatusLineCapabilities()
	if len(caps) != 6 {
		t.Fatalf("expected 6 program capabilities, got %d", len(caps))
	}
	var sawChatGPT bool
	for _, c := range caps {
		if c.Program == "chatgpt" {
			sawChatGPT = true
			if c.Supported {
				t.Fatal("chatgpt must be marked Supported=false")
			}
		}
	}
	if !sawChatGPT {
		t.Fatal("missing chatgpt capability")
	}
}

func TestReconnectWatcherOneClickOffPersists(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	w := newReconnectWatcher(dir, 60*time.Second, func() time.Time { return now })
	if !w.View().Enabled {
		t.Fatal("expected notices enabled by default")
	}
	if err := w.SetEnabled(false); err != nil {
		t.Fatal(err)
	}
	w2 := newReconnectWatcher(dir, 60*time.Second, func() time.Time { return now })
	if w2.View().Enabled {
		t.Fatal("expected disabled preference to persist across restart")
	}
	// Transitioning while disabled must emit no notice.
	onlinePS := &status.ProxyStatus{Cell: "design", InstanceID: "ins_Design01", Reachable: true, Bound: true, Mesh: "up", Harness: "chatgpt"}
	w2.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "running", onlinePS, true))
	now = now.Add(5 * time.Second)
	w2.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "stopped", nil, false))
	now = now.Add(5 * time.Second)
	if n := w2.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "running", onlinePS, true)); n != nil {
		t.Fatalf("disabled watcher must not emit notice, got %+v", n)
	}
}

func TestReconnectTrayOverride(t *testing.T) {
	now := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	w := newReconnectWatcher(t.TempDir(), 60*time.Second, func() time.Time { return now })
	u := &UI{reconnect: w}
	onlinePS := &status.ProxyStatus{Cell: "design", InstanceID: "ins_Design01", Reachable: true, Bound: true, Mesh: "up", Harness: "chatgpt"}
	w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "running", onlinePS, true))

	st, tip := u.reconnectTrayOverride("ok", "a4sx Mesh: 1 cell running here")
	if st != "ok" || !strings.Contains(tip, "1 cell online") {
		t.Fatalf("online tray override got (%q, %q)", st, tip)
	}

	now = now.Add(5 * time.Second)
	w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "", nil, true))
	now = now.Add(65 * time.Second)
	w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "", nil, true))

	st, tip = u.reconnectTrayOverride("ok", "a4sx Mesh: 1 cell running here")
	if st != "warn" || !strings.Contains(tip, "didn't come back") {
		t.Fatalf("timeout tray override got (%q, %q)", st, tip)
	}
}

// TestReconnectSubprocessRealRestart spins up a real loopback HTTP helper subprocess standing in
// for a local cell proxy, kills it, restarts it, and proves the watcher detects online -> closed ->
// online with real TCP probes (no mocked ProxyStatus).
func TestReconnectSubprocessRealRestart(t *testing.T) {
	if os.Getenv("A4SX_TEST_PROXY_HELPER") == "1" {
		unread, _ := strconv.Atoi(os.Getenv("A4SX_TEST_UNREAD"))
		ln, err := net.Listen("tcp", os.Getenv("A4SX_TEST_ADDR"))
		if err != nil {
			os.Exit(2)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cell": "design", "mesh": "up", "mesh_name": "Studio",
				"bound": true, "unread_count": unread, "harness": "chatgpt",
			})
		}))
		srv.Listener = ln
		srv.Start()
		select {}
	}

	probe := func(addr string) *status.ProxyStatus {
		client := &http.Client{Timeout: 300 * time.Millisecond}
		resp, err := client.Get("http://" + addr + "/v1/status")
		if err != nil {
			return nil
		}
		defer resp.Body.Close()
		var body struct {
			Cell        string `json:"cell"`
			Mesh        string `json:"mesh"`
			MeshName    string `json:"mesh_name"`
			Bound       bool   `json:"bound"`
			UnreadCount int    `json:"unread_count"`
			Harness     string `json:"harness"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			return nil
		}
		return &status.ProxyStatus{
			Cell: body.Cell, InstanceID: "ins_Design01", Mesh: body.Mesh, MeshName: body.MeshName,
			Reachable: true, Bound: body.Bound, UnreadCount: body.UnreadCount, Harness: body.Harness,
		}
	}

	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	startHelper := func(unread int) *exec.Cmd {
		cmd := exec.Command(os.Args[0], "-test.run=^TestReconnectSubprocessRealRestart$")
		cmd.Env = append(os.Environ(), "A4SX_TEST_PROXY_HELPER=1", "A4SX_TEST_ADDR="+addr, "A4SX_TEST_UNREAD="+strconv.Itoa(unread))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if probe(addr) != nil {
				return cmd
			}
			time.Sleep(25 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		t.Fatalf("helper subprocess did not listen on %s", addr)
		return nil
	}

	cmd1 := startHelper(0)
	t.Cleanup(func() {
		if cmd1 != nil && cmd1.Process != nil {
			_ = cmd1.Process.Kill()
			_, _ = cmd1.Process.Wait()
		}
	})

	now := time.Now()
	w := newReconnectWatcher(t.TempDir(), 60*time.Second, func() time.Time { return now })
	ps1 := probe(addr)
	if n := w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "running", ps1, true)); n != nil {
		t.Fatalf("baseline emitted notice: %+v", n)
	}

	// Kill subprocess really.
	_ = cmd1.Process.Kill()
	_, _ = cmd1.Process.Wait()
	cmd1 = nil
	now = now.Add(2 * time.Second)
	if probe(addr) != nil {
		t.Fatal("killed subprocess still responded")
	}
	w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "stopped", nil, false))

	// Restart subprocess with 1 waiting message.
	cmd2 := startHelper(1)
	defer func() {
		_ = cmd2.Process.Kill()
		_, _ = cmd2.Process.Wait()
	}()
	now = now.Add(4 * time.Second)
	ps2 := probe(addr)
	n := w.Observe(testCellSnapshot("design", "mesh-1", "Studio", "ins_Design01", "chatgpt", "running", ps2, true))
	if n == nil || n.Message != "«design» is back online · 1 message waiting" {
		t.Fatalf("expected real subprocess restart back-online notice, got %+v", n)
	}
}

func TestReconnectAssetsWiredAndSafe(t *testing.T) {
	idx, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(idx), `/reconnect_banner.css`) || !strings.Contains(string(idx), `/reconnect_banner.js`) {
		t.Fatal("index.html missing reconnect_banner.css or reconnect_banner.js")
	}
	jsBytes, err := assetsFS.ReadFile("assets/reconnect_banner.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	if strings.Contains(js, "innerHTML") {
		t.Fatal("reconnect_banner.js must not use innerHTML")
	}
	for _, want := range []string{
		"GetReconnectStatus",
		"ReconnectCell",
		"DismissReconnectNotice",
		"SetReconnectNoticesEnabled",
		"reconnect:update",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("reconnect_banner.js missing %q", want)
		}
	}
	if _, err := assetsFS.ReadFile("assets/reconnect_banner.css"); err != nil {
		t.Fatalf("missing reconnect_banner.css: %v", err)
	}
	// Verify syntax via node if installed.
	if node, err := exec.LookPath("node"); err == nil {
		tmp := filepath.Join(t.TempDir(), "reconnect_banner.mjs")
		if err := os.WriteFile(tmp, jsBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(node, "--check", tmp).CombinedOutput(); err != nil {
			t.Fatalf("node --check reconnect_banner.js failed: %v\n%s", err, out)
		}
	}
}

// TestReconnectMeshScopingAndInstanceIDPrecedence covers finding 04(a):
// - A stopped "design" in mesh A must NOT count as online because "design" runs in mesh B.
// - When both sides have an instance ID, ONLY the instance ID may decide a match.
func TestReconnectMeshScopingAndInstanceIDPrecedence(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	snap := status.Snapshot{
		At: now.Unix(),
		Me: map[string]any{"ok": true},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{
					"name":        "design",
					"mesh_id":     "msh_MeshA001",
					"mesh_name":   "Mesh A",
					"instance_id": "ins_DesignA1",
					"harness":     "chatgpt",
					"local":       map[string]any{"state": "stopped"},
				},
			},
		},
		// Proxy for a different cell with the same name in Mesh B.
		Proxies: map[string]status.ProxyStatus{
			"design": {
				Cell: "design", InstanceID: "ins_DesignB2", MeshID: "msh_MeshB002", MeshName: "Mesh B",
				Reachable: true, Bound: true, Mesh: "up", Harness: "chatgpt",
			},
		},
		// MeshPeers online ONLY in Mesh B (same name "design").
		MeshPeers: map[string]any{
			"msh_MeshB002": []any{
				map[string]any{"name": "design", "instance_id": "ins_DesignB2", "presence": "online"},
			},
		},
	}

	obs := observeSnapshotCells(snap)
	var designA *observedCell
	for i := range obs {
		if obs[i].InstanceID == "ins_DesignA1" {
			designA = &obs[i]
			break
		}
	}
	if designA == nil {
		t.Fatalf("missing design in mesh A from observeSnapshotCells: %+v", obs)
	}
	if designA.State == CellStateOnline || designA.LeftTreeOnline {
		t.Fatalf("stopped design in mesh A must NOT count as online because design runs in mesh B: %+v", *designA)
	}
	// Also verify meshPeerOnlineForCell never leaks across meshes when instance IDs are missing.
	snapNoIID := status.Snapshot{
		MeshPeers: map[string]any{
			"msh_MeshB002": []any{
				map[string]any{"name": "design", "presence": "online"},
			},
		},
	}
	if meshPeerOnlineForCell(snapNoIID, "msh_MeshA001", "", "design") {
		t.Fatal("meshPeerOnlineForCell leaked online status from mesh B into mesh A")
	}
}

// TestReconnectLocalRunningWithoutMeshConnectionGetsNotice covers finding 04(b):
// local.state == "running" alone with mesh connection down must NOT count as online
// and MUST emit the "didn't come back" notice after the timeout.
func TestReconnectLocalRunningWithoutMeshConnectionGetsNotice(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	w := newReconnectWatcher(t.TempDir(), 60*time.Second, func() time.Time { return now })

	onlinePS := &status.ProxyStatus{
		Cell: "design", InstanceID: "ins_Design01", MeshID: "msh_Studio01", MeshName: "Studio",
		Reachable: true, Bound: true, Mesh: "up", Harness: "chatgpt",
	}
	w.Observe(testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "running", onlinePS, true))

	// Process is running locally (local.state=="running" + live session), but mesh connection is down (no reachable proxy, no online peer).
	now = now.Add(5 * time.Second)
	downSnap := testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "running", nil, true)
	if n := w.Observe(downSnap); n != nil {
		t.Fatalf("unexpected early notice: %+v", n)
	}
	view := w.View()
	if len(view.Cells) != 1 || view.Cells[0].State != CellStateRunningDisconnected {
		t.Fatalf("expected running_disconnected when local.state==running but mesh down, got %+v", view.Cells)
	}
	if view.AllOnline {
		t.Fatal("AllOnline must be false when local process is running but mesh connection is down")
	}

	now = now.Add(60 * time.Second)
	n := w.Observe(downSnap)
	if n == nil || n.Kind != "timeout" {
		t.Fatalf("expected timeout notice when local.state==running with mesh down for 60s, got %+v", n)
	}
}

// TestReconnectCellChecksLiveSnapshotBeforeActing covers finding 04(c):
// UI.ReconnectCell must consult a live snapshot before acting so a cell that came
// up since the cached snapshot does not trigger a spurious reconnect.
func TestReconnectCellChecksLiveSnapshotBeforeActing(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	w := newReconnectWatcher(dir, 60*time.Second, func() time.Time { return now })

	staleOffline := testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "stopped", nil, false)
	w.Observe(staleOffline)

	onlinePS := &status.ProxyStatus{
		Cell: "design", InstanceID: "ins_Design01", MeshID: "msh_Studio01", MeshName: "Studio",
		Reachable: true, Bound: true, Mesh: "up", Harness: "chatgpt",
	}
	liveOnline := testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "running", onlinePS, true)

	called := false
	u := &UI{
		prefsDir:  dir,
		reconnect: w,
		snap:      &staleOffline,
		takeFn: func(status.Amdx) status.Snapshot {
			return liveOnline
		},
		reconnectCellFn: func(target status.CellTarget) status.ActionResult {
			called = true
			return status.ActionResult{OK: true, Status: status.ActionStatusOK, Cell: target.Name}
		},
	}

	res := u.ReconnectCell("design", "msh_Studio01", "ins_Design01")
	if called {
		t.Fatal("ReconnectCell acted on stale offline snapshot despite live online snapshot")
	}
	if res.OK || res.Error != "already_running" {
		t.Fatalf("expected already_running refusal from live snapshot check, got %+v", res)
	}
}

// TestReconnectCellRefusesWhenCellsUnreadable covers round-2 finding 04:
// When the live snapshot returns Errors["cells"] set, ReconnectCell must NOT act
// and must surface the exact message "Couldn't check whether the cell is running. Try again."
func TestReconnectCellRefusesWhenCellsUnreadable(t *testing.T) {
	now := time.Date(2026, 12, 27, 9, 30, 0, 0, time.UTC)
	dir := t.TempDir()
	w := newReconnectWatcher(dir, 60*time.Second, func() time.Time { return now })

	staleOffline := testCellSnapshot("design", "msh_Studio01", "Studio", "ins_Design01", "chatgpt", "stopped", nil, false)
	w.Observe(staleOffline)

	unreadableSnap := status.Snapshot{
		At:     now.Unix(),
		Errors: map[string]string{"cells": "exit status 1: permission denied"},
	}

	called := false
	u := &UI{
		prefsDir:  dir,
		reconnect: w,
		snap:      &staleOffline,
		takeFn: func(status.Amdx) status.Snapshot {
			return unreadableSnap
		},
		reconnectCellFn: func(target status.CellTarget) status.ActionResult {
			called = true
			return status.ActionResult{OK: true, Status: status.ActionStatusOK, Cell: target.Name}
		},
	}

	res := u.ReconnectCell("design", "msh_Studio01", "ins_Design01")
	if called {
		t.Fatal("ReconnectCell acted despite Errors[\"cells\"] being set")
	}
	const want = "Couldn't check whether the cell is running. Try again."
	if res.OK || res.Summary != want {
		t.Fatalf("got OK=%v Summary=%q, want OK=false Summary=%q", res.OK, res.Summary, want)
	}
}
