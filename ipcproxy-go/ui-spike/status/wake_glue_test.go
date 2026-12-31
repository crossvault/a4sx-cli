package status

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestDecodeProxyStatusWakeAndBrakeFields(t *testing.T) {
	rawPush := []byte(`{
		"cell":"oc-a",
		"mcp_attach":true,
		"harness":"opencode",
		"delivery_mode":"push",
		"auto_wake":true,
		"wake_brake":{
			"enabled":true,
			"state":"slowed",
			"limit":30,
			"window_min":10,
			"slow_interval_min":10,
			"deliver_now_label":"Deliver now",
			"switch_label":"Slow down endless replies",
			"slowed_peers":[{"peer":"oc-b","reason":"This chat and \u00aboc-b\u00bb keep answering each other. Messages from \u00aboc-b\u00bb now arrive every 10 minutes.","next_wake_at":"2026-12-25T11:20:00Z","wakes_in_window":31,"pending":true}]
		}
	}`)
	ps, err := DecodeProxyStatus(rawPush)
	if err != nil {
		t.Fatal(err)
	}
	if !ps.HasAutoWake || !ps.AutoWake || ps.WakeMode != "auto" || ps.DeliveryMode != "push" {
		t.Fatalf("unexpected push decode: %+v", ps)
	}
	if ps.WakeBrake == nil || ps.WakeBrake.State != "slowed" || len(ps.WakeBrake.SlowedPeers) != 1 || ps.WakeBrake.SlowedPeers[0].Peer != "oc-b" {
		t.Fatalf("unexpected wake_brake: %+v", ps.WakeBrake)
	}

	rawPull := []byte(`{
		"cell":"oc-a",
		"mcp_attach":true,
		"harness":"opencode",
		"delivery_mode":"pull",
		"auto_wake":false,
		"auto_wake_reason":"cell_off"
	}`)
	ps2, err := DecodeProxyStatus(rawPull)
	if err != nil {
		t.Fatal(err)
	}
	if !ps2.HasAutoWake || ps2.AutoWake || ps2.WakeMode != WakeModePullOnly || ps2.AutoWakeReason != "cell_off" {
		t.Fatalf("unexpected pull decode: %+v", ps2)
	}
}

func TestDeliverWakeNowLoopbackAuthAndNoOrigin(t *testing.T) {
	const secretTok = "tok_super_secret_test_12345"
	const uiTok = "uitok_super_secret_deliver_now_1234567890"
	var gotAuth, gotOrigin, gotPath, gotPeer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotOrigin = r.Header.Get("Origin")
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		var m map[string]string
		_ = json.Unmarshal(b, &m)
		gotPeer = m["peer"]
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"delivered":1,"wake_brake":{"enabled":true,"state":"slowed"}}`))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}

	a4sxDir := t.TempDir()
	cellsDir := filepath.Join(a4sxDir, "attach", "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	state := map[string]any{
		"v": 1, "pid": os.Getpid(), "port": port, "token": secretTok,
		"cell": "oc-a", "instance_id": "ins_TestDeliverNow01", "mcp_attach": true,
	}
	sb, _ := json.Marshal(state)
	if err := os.WriteFile(filepath.Join(cellsDir, "ins_TestDeliverNow01.json"), sb, 0o600); err != nil {
		t.Fatal(err)
	}

	origAlive := procAliveFn
	procAliveFn = func(pid int, wantStart string) bool { return pid == os.Getpid() }
	defer func() { procAliveFn = origAlive }()

	// DeliverWakeNow uses the normal cell token (as in develop), even when no uiToken is registered!
	ClearUIToken("ins_TestDeliverNow01")
	res := DeliverWakeNowWithClient(a4sxDir, "oc-a", "ins_TestDeliverNow01", "oc-b", srv.Client())
	if !res.OK || gotPath != "/v1/wake/deliver-now" || gotAuth != "Bearer "+secretTok || gotOrigin != "" || gotPeer != "oc-b" {
		t.Fatalf("unexpected DeliverWakeNow result/request: res=%+v path=%q auth=%q origin=%q peer=%q", res, gotPath, gotAuth, gotOrigin, gotPeer)
	}
	rawRes, _ := json.Marshal(res)
	if strings.Contains(string(rawRes), secretTok) || strings.Contains(string(rawRes), uiTok) {
		t.Fatalf("ActionResult leaked token!")
	}

	// Reject control characters in peer without hitting loopback.
	bad := DeliverWakeNowWithClient(a4sxDir, "oc-a", "ins_TestDeliverNow01", "bad\npeer", srv.Client())
	if bad.OK || bad.Error != "invalid_peer" {
		t.Fatalf("expected invalid_peer error, got %+v", bad)
	}
}

func TestSetCellAutoWakeAndSlowDownRepliesArgs(t *testing.T) {
	if !CellWakingUIEnabled { t.Skip("switched off in 0.1.8") }
	var calls [][]string
	r := &ActionRunner{
		CLI: Amdx{Bin: "a4sx", Origin: "test"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			cp := append([]string(nil), args...)
			calls = append(calls, cp)
			return CommandOutput{Stdout: []byte("ok\n")}, nil
		},
	}
	meshID := "msh_" + strings.Repeat("a", 32)
	res1 := r.SetCellAutoWake(context.Background(), "alpha", meshID, "off")
	if !res1.OK {
		t.Fatalf("SetCellAutoWake failed: %+v", res1)
	}
	res2 := r.SetCellSlowDownReplies(context.Background(), "solo", "standalone", "on")
	if !res2.OK {
		t.Fatalf("SetCellSlowDownReplies failed: %+v", res2)
	}
	want := [][]string{
		{"cell", "wake", "alpha", "off", "--mesh", meshID},
		{"cell", "slow-down-replies", "solo", "on", "--mesh", "standalone"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("CLI args = %v, want %v", calls, want)
	}
	if bad := r.SetCellAutoWake(context.Background(), "alpha", meshID, "maybe"); bad.OK {
		t.Fatalf("expected invalid state to fail")
	}
}
