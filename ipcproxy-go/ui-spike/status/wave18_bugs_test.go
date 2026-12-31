package status

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestWave18_PollClearsUIApprovalAvailableWithoutUIToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"cell": "shared-ui-cell",
			"instance_id": "ins_Wave18NoTok01",
			"mcp_attach": true,
			"harness": "grok",
			"ui_approval_available": true,
			"grok_ui_approval_available": true
		}`))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("parse server port: %v", err)
	}

	dir := t.TempDir()
	cellsDir := filepath.Join(dir, "attach", "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	stateJSON := fmt.Sprintf(`{"pid":%d,"port":%d,"token":"tok-w18","cell":"shared-ui-cell","instance_id":"ins_Wave18NoTok01"}`, os.Getpid(), port)
	if err := os.WriteFile(filepath.Join(cellsDir, "ins_Wave18NoTok01.json"), []byte(stateJSON), 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}

	ClearUIToken("ins_Wave18NoTok01")
	t.Cleanup(func() { ClearUIToken("ins_Wave18NoTok01") })

	origAlive := procAliveFn
	procAliveFn = func(pid int, wantStart string) bool { return true }
	t.Cleanup(func() { procAliveFn = origAlive })

	res := PollProxyStatusesWithClient(dir, srv.Client())
	ps, ok := res["shared-ui-cell"]
	if !ok {
		t.Fatalf("missing polled status for shared-ui-cell")
	}
	if ps.GrokUIApprovalAvailable {
		t.Fatalf("expected GrokUIApprovalAvailable=false when uiToken is absent")
	}
	if ps.UIApprovalAvailable {
		t.Fatalf("expected UIApprovalAvailable=false when uiToken is absent")
	}
}

func TestWave18_DecodeProxyStatusPreservesExactPendingSendDraftsAndClampsCount(t *testing.T) {
	raw := []byte(`{
		"cell": "c1",
		"pending_sends_count": -3,
		"pending_sends": [
			{"draft_id": "dup", "draft": "first\u200btext", "peer": "p1", "state": "waiting"},
			{"draft_id": "dup", "draft": "second\u202etext", "peer": "p2", "state": "waiting"}
		]
	}`)
	ps, err := DecodeProxyStatus(raw)
	if err != nil {
		t.Fatalf("DecodeProxyStatus: %v", err)
	}
	if ps.PendingSendsCount != 0 {
		t.Fatalf("expected negative PendingSendsCount clamped to 0, got %d", ps.PendingSendsCount)
	}
	if len(ps.PendingSends) != 2 {
		t.Fatalf("expected 2 pending sends, got %d", len(ps.PendingSends))
	}
	if ps.PendingSends[0].Draft != "first\u200btext" || !ps.PendingSends[0].HasHidden {
		t.Fatalf("expected first exact raw draft preserved with hidden flag, got %q (hasHidden=%v)", ps.PendingSends[0].Draft, ps.PendingSends[0].HasHidden)
	}
	if ps.PendingSends[1].Draft != "second\u202etext" || !ps.PendingSends[1].HasHidden {
		t.Fatalf("expected second exact raw draft preserved with hidden flag, got %q (hasHidden=%v)", ps.PendingSends[1].Draft, ps.PendingSends[1].HasHidden)
	}
}

func TestWave18_DecodeSanitizedJSONObjectNull(t *testing.T) {
	obj, err := decodeSanitizedJSONObject([]byte("  null \n"))
	if err != nil {
		t.Fatalf("unexpected error for null JSON: %v", err)
	}
	if obj != nil {
		b, _ := json.Marshal(obj)
		t.Fatalf("expected nil map for null JSON, got %s", b)
	}

	runner := NewActionRunner(Amdx{Origin: CLIOriginExplicit})
	runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
		return CommandOutput{Stdout: []byte("null")}, nil
	}
	hs := runner.HostStatus(context.Background())
	if hs.OK || hs.Status != ActionStatusUnavailable {
		t.Fatalf("expected HostStatus(null) unavailable/!OK, got ok=%v status=%q data=%v", hs.OK, hs.Status, hs.Data)
	}
}

func TestWave18_CheckUpdateDoesNotFlagOlderLatestVersion(t *testing.T) {
	runner := NewActionRunner(Amdx{Origin: CLIOriginExplicit})
	runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
		if len(args) > 0 && args[0] == "--version" {
			return CommandOutput{Stdout: []byte("a4sx 1.2.0\n")}, nil
		}
		return CommandOutput{Stdout: []byte(`{"current_version":"1.2.0","latest_version":"1.1.9"}`)}, nil
	}
	st := runner.CheckUpdate(context.Background())
	if st.Available {
		t.Fatalf("expected Available=false when latest_version (1.1.9) < current_version (1.2.0), got %+v", st)
	}

	runner.RunCmd = func(ctx context.Context, args []string) (CommandOutput, error) {
		if len(args) > 0 && args[0] == "--version" {
			return CommandOutput{Stdout: []byte("a4sx 1.2.0\n")}, nil
		}
		return CommandOutput{Stdout: []byte(`{"current_version":"1.2.0","latest_version":"1.2.1"}`)}, nil
	}
	st2 := runner.CheckUpdate(context.Background())
	if !st2.Available {
		t.Fatalf("expected Available=true when latest_version (1.2.1) > current_version (1.2.0), got %+v", st2)
	}
}
