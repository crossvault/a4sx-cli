package status

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecodeProxyStatusPendingSendsPreservesHiddenCharsPerItem(t *testing.T) {
	raw := []byte(`{
		"cell": "oc-a",
		"mcp_attach": true,
		"harness": "opencode",
		"ui_approval_available": true,
		"pending_sends_count": 2,
		"pending_sends_full": true,
		"pending_sends_full_text": "32 answers are waiting here. Send, copy or discard some of them. Until then new messages wait and don't start this chat.",
		"pending_sends": [
			{
				"draft_id": "gdr_1",
				"sha256": "` + strings.Repeat("a", 64) + `",
				"waking_msg_id": "m1",
				"peer": "alice",
				"program": "opencode",
				"harness": "opencode",
				"draft": "A\u202EB",
				"state": "pending"
			},
			{
				"draft_id": "gdr_2",
				"sha256": "` + strings.Repeat("b", 64) + `",
				"waking_msg_id": "m2",
				"peer": "bob",
				"program": "codex",
				"harness": "codex",
				"draft": "Clean answer",
				"state": "pending"
			}
		]
	}`)
	ps, err := DecodeProxyStatus(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !ps.UIApprovalAvailable || !ps.PendingSendsFull || ps.PendingSendsFullText != PendingSendsFullText {
		t.Fatalf("unexpected top-level fields: %+v", ps)
	}
	if len(ps.PendingSends) != 2 {
		t.Fatalf("len(PendingSends)=%d, want 2", len(ps.PendingSends))
	}
	if ps.PendingSends[0].Program != "opencode" || ps.PendingSends[0].Draft != "A\u202EB" ||
		!ps.PendingSends[0].HasHidden || ps.PendingSends[0].DraftVisible != "A[U+202E]B" {
		t.Fatalf("item 0 mismatch: %+v", ps.PendingSends[0])
	}
	if ps.PendingSends[1].Program != "codex" || ps.PendingSends[1].Draft != "Clean answer" || ps.PendingSends[1].HasHidden {
		t.Fatalf("item 1 mismatch: %+v", ps.PendingSends[1])
	}
}

type statusRoundTripFunc func(*http.Request) (*http.Response, error)

func (fn statusRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestDiscardWakeDraftUsesCellTokenNoOrigin(t *testing.T) {
	dir := t.TempDir()
	cellsDir := filepath.Join(dir, "attach", "cells")
	if err := os.MkdirAll(cellsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	iid := "ins_Disc01"
	cellTok := "tok_normal_cell_123456"
	state := map[string]any{
		"cell":        "oc-a",
		"instance_id": iid,
		"pid":         os.Getpid(),
		"port":        45678,
		"token":       cellTok,
		"mcp_attach":  true,
	}
	b, _ := json.Marshal(state)
	if err := os.WriteFile(filepath.Join(cellsDir, iid+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	var gotPath, gotAuth, gotOrigin string
	var gotBody map[string]any
	client := &http.Client{Transport: statusRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotPath = req.URL.Path
		gotAuth = req.Header.Get("Authorization")
		gotOrigin = req.Header.Get("Origin")
		raw, _ := io.ReadAll(req.Body)
		_ = json.Unmarshal(raw, &gotBody)
		return &http.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"ok":true,"discarded":true,"draft_id":"gdr_99","pending_sends_count":0}`)),
		}, nil
	})}
	oldAlive := procAliveFn
	procAliveFn = func(int, string) bool { return true }
	defer func() { procAliveFn = oldAlive }()

	res := DiscardWakeDraftWithClient(dir, "oc-a", iid, "gdr_99", client)
	if !res.OK || gotPath != "/v1/wake/discard-draft" || gotAuth != "Bearer "+cellTok || gotOrigin != "" || gotBody["draft_id"] != "gdr_99" {
		t.Fatalf("unexpected discard request: res=%+v path=%q auth=%q origin=%q body=%+v", res, gotPath, gotAuth, gotOrigin, gotBody)
	}
}
