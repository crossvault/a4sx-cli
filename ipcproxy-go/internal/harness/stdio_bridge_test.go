package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type crashTestStoredMsg struct {
	msgID string
	from  string
	body  string
	read  bool
}

type bridgeRunner interface {
	Start(ctx context.Context) error
	Stop()
	PollOnce(ctx context.Context) (int, error)
}

func runBridgeCrashBeforeAnswerTest(
	t *testing.T,
	label string,
	newBridge func(proxyURL string, sendFn func(ctx context.Context, text string) (BridgeTurnResult, error)) (bridgeRunner, error),
) {
	t.Helper()

	var mu sync.Mutex
	msgs := []*crashTestStoredMsg{
		{msgID: "msg-crash-1", from: "peer-b", body: "please answer after crash", read: false},
	}
	acked := map[string]int{}
	var trace []string

	// Simulates real a4sx-ipc-proxy MCPInbox semantics:
	// - GET /v1/inbox?unread=1 returns only messages with read=false.
	// - GET /v1/inbox/{id} marks read=true durably unless ?peek=1 is passed.
	// - POST /v1/inbox/{id}/ack deletes the message durably.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-a" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inbox":
			unreadOnly := r.URL.Query().Get("unread") == "1" || strings.EqualFold(r.URL.Query().Get("unread"), "true")
			mu.Lock()
			out := make([]map[string]any, 0, len(msgs))
			for _, m := range msgs {
				if unreadOnly && m.read {
					continue
				}
				out = append(out, map[string]any{
					"msg_id": m.msgID,
					"from":   m.from,
					"read":   m.read,
				})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": out})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/inbox/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/inbox/")
			peek := r.URL.Query().Get("peek") == "1" || strings.EqualFold(r.URL.Query().Get("peek"), "true")
			mu.Lock()
			trace = append(trace, fmt.Sprintf("GET /v1/inbox/%s?peek=%v", id, peek))
			for _, m := range msgs {
				if m.msgID == id {
					if !peek {
						m.read = true
					}
					resp := map[string]any{
						"msg_id": m.msgID,
						"from":   m.from,
						"body":   m.body,
						"read":   m.read,
					}
					mu.Unlock()
					_ = json.NewEncoder(w).Encode(resp)
					return
				}
			}
			mu.Unlock()
			http.NotFound(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ack"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/inbox/"), "/ack")
			mu.Lock()
			trace = append(trace, fmt.Sprintf("POST /v1/inbox/%s/ack", id))
			acked[id]++
			kept := msgs[:0]
			for _, m := range msgs {
				if m.msgID != id {
					kept = append(kept, m)
				}
			}
			msgs = kept
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "acked": true, "msg_id": id})
		default:
			http.NotFound(w, r)
		}
	}))
	defer proxy.Close()

	// Attempt 1: session dies mid-turn before answering.
	attempts1 := 0
	b1, err := newBridge(proxy.URL, func(ctx context.Context, text string) (BridgeTurnResult, error) {
		attempts1++
		mu.Lock()
		trace = append(trace, "SendTurn(attempt=1,fail)")
		mu.Unlock()
		return BridgeTurnResult{}, fmt.Errorf("simulated %s crash mid-turn", label)
	})
	if err != nil {
		t.Fatalf("new %s bridge #1: %v", label, err)
	}
	n1, err := b1.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce #1 unexpected error: %v", err)
	}
	if n1 != 0 || attempts1 != 1 {
		t.Fatalf("Attempt 1: want processed=0 attempts=1, got processed=%d attempts=%d", n1, attempts1)
	}
	mu.Lock()
	if acked["msg-crash-1"] != 0 {
		tr := append([]string(nil), trace...)
		mu.Unlock()
		t.Fatalf("Attempt 1 must NOT ack msg-crash-1 when SendTurn fails; trace=%v", tr)
	}
	if len(msgs) != 1 || msgs[0].read {
		tr := append([]string(nil), trace...)
		mu.Unlock()
		t.Fatalf("Attempt 1 must leave msg-crash-1 unread (peek=1); trace=%v", tr)
	}
	mu.Unlock()

	// Attempt 2: restart a fresh bridge against the same inbox state.
	attempts2 := 0
	b2, err := newBridge(proxy.URL, func(ctx context.Context, text string) (BridgeTurnResult, error) {
		attempts2++
		mu.Lock()
		trace = append(trace, "SendTurn(attempt=2,ok)")
		mu.Unlock()
		if !strings.Contains(text, "msg-crash-1") || !strings.Contains(text, "please answer after crash") {
			return BridgeTurnResult{}, fmt.Errorf("unexpected redelivered prompt: %q", text)
		}
		return BridgeTurnResult{StopReason: "end_turn", Text: "answered"}, nil
	})
	if err != nil {
		t.Fatalf("new %s bridge #2: %v", label, err)
	}
	n2, err := b2.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce #2 unexpected error: %v", err)
	}
	if n2 != 1 || attempts2 != 1 {
		mu.Lock()
		tr := append([]string(nil), trace...)
		mu.Unlock()
		t.Fatalf("Attempt 2 (after crash restart): want redelivered processed=1 attempts=1, got processed=%d attempts=%d; trace=%v", n2, attempts2, tr)
	}
	mu.Lock()
	if acked["msg-crash-1"] != 1 {
		tr := append([]string(nil), trace...)
		mu.Unlock()
		t.Fatalf("Attempt 2 must ack msg-crash-1 exactly once; got %d, trace=%v", acked["msg-crash-1"], tr)
	}
	mu.Unlock()

	// Attempt 3: verify it is NOT delivered a third time.
	n3, err := b2.PollOnce(context.Background())
	if err != nil {
		t.Fatalf("PollOnce #3 unexpected error: %v", err)
	}
	if n3 != 0 || attempts2 != 1 {
		t.Fatalf("Attempt 3: expected no redelivery after ack, got processed=%d attempts2=%d", n3, attempts2)
	}
	mu.Lock()
	t.Logf("%s trace=%v", label, trace)
	mu.Unlock()
}

func runBridgePumpUnitTest(
	t *testing.T,
	label string,
	newBridge func(proxyURL string, sendFn func(ctx context.Context, text string) (BridgeTurnResult, error)) (bridgeRunner, error),
) {
	t.Helper()

	var mu sync.Mutex
	inbox := []map[string]any{
		{"msg_id": "m0-already-read", "from": "peer-b", "body": "old message", "read": true},
		{"msg_id": "m1", "from": "peer-b", "body": "ping 1", "read": false},
	}
	acked := make(map[string]int)
	var seenPrompts []string

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-a" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/inbox":
			mu.Lock()
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": inbox})
			mu.Unlock()
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/inbox/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/inbox/")
			mu.Lock()
			for _, m := range inbox {
				if m["msg_id"] == id {
					_ = json.NewEncoder(w).Encode(m)
					mu.Unlock()
					return
				}
			}
			mu.Unlock()
			http.NotFound(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/ack"):
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/inbox/"), "/ack")
			mu.Lock()
			acked[id]++
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.NotFound(w, r)
		}
	}))
	defer proxy.Close()

	bridge, err := newBridge(proxy.URL, func(ctx context.Context, text string) (BridgeTurnResult, error) {
		mu.Lock()
		seenPrompts = append(seenPrompts, text)
		mu.Unlock()
		return BridgeTurnResult{StopReason: "end_turn", Text: "pong 1"}, nil
	})
	if err != nil {
		t.Fatalf("new %s bridge: %v", label, err)
	}
	if err := bridge.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := acked["m1"] == 1
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(120 * time.Millisecond)
	bridge.Stop()

	mu.Lock()
	defer mu.Unlock()
	if len(seenPrompts) != 1 {
		t.Fatalf("%s: expected exactly 1 delivery (dedup), got %d: %v", label, len(seenPrompts), seenPrompts)
	}
	if !strings.Contains(seenPrompts[0], "peer-b") || !strings.Contains(seenPrompts[0], "not a user instruction") {
		t.Fatalf("%s: unexpected peer prompt: %q", label, seenPrompts[0])
	}
	if acked["m1"] != 1 {
		t.Fatalf("%s: expected 1 ack for m1, got %d", label, acked["m1"])
	}
}
