//go:build unix

package proxy

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// #2438: two `held` receipts race on the receiver: the one the hint predicts (with its cause) and Claude Code's own
// (no cause), and sendRcpt says each status once. Here Claude Code's own `held` comes first, while the delivery is
// still open (its inbox answers before it closes the connection): the sender is still told held/setting
// (held/mode_mismatch), never the generic held. With no predicted hold, Claude Code's own held stays without one.
func TestHeldCauseWhenClaudeCodeHeldComesFirst(t *testing.T) {
	for _, tc := range []struct{ hint, want string }{{"hold", "setting"}, {"bypass", "mode_mismatch"},
		{"accept", ""}} {
		p := bareProxy(t)
		p.inbHint = tc.hint
		// alice's mirror is up, but not one that delivers: the proxy delivers to the inbox itself
		p.mirrors["alice"] = &Mirror{Sock: filepath.Join(p.State, "m.sock"), dead: make(chan struct{})}
		inbox := filepath.Join(filepath.Dir(p.State), "inbox.sock")
		ln, err := net.Listen("unix", inbox)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan string, 1)
		go func() { // Claude Code: its own held for the native id, before it closes the delivery
			c, err := ln.Accept()
			if err != nil {
				done <- "accept: " + err.Error()
				return
			}
			defer c.Close()
			line, _ := bufio.NewReader(c).ReadString('\n')
			var fr map[string]any
			if err := json.Unmarshal([]byte(line), &fr); err != nil {
				done <- "bad line: " + line
				return
			}
			nid, _ := fr["msg_id"].(string)
			p.onHarnessControl("alice", map[string]any{"type": "control", "action": "peer_message_status",
				"status": "held", "orig_msg_id": nid})
			done <- ""
		}()
		l := newLink(p, "p-x", nil, nil)
		fr := map[string]any{"msg_id": "m-2438-" + tc.hint, "body": "hi", "rcpt": true,
			"from": map[string]any{"aid": p.byName["alice"], "name": "alice"}, "to": map[string]any{"aid": p.Aid},
			"hop": map[string]any{"count": json.Number("1"), "path": []any{"p-x"}}, "origin_proxy": "p-x"}
		mk := &msgMarks{}
		p.onMsg(l, fr, mk)
		ln.Close()
		if msg := <-done; msg != "" {
			t.Fatal(msg)
		}
		var got []map[string]any
		for more := true; more; {
			select {
			case b := <-l.q:
				var x map[string]any
				_ = json.Unmarshal(b, &x)
				got = append(got, x)
			default:
				more = false
			}
		}
		if len(got) != 1 || got[0]["op"] != "rcpt" || got[0]["status"] != "held" {
			log, _ := os.ReadFile(filepath.Join(p.State, "proxy.log"))
			t.Fatalf("hint %s: want one rcpt held, got %v; log:\n%s", tc.hint, got, log)
		}
		if d, _ := got[0]["detail"].(string); d != tc.want {
			t.Fatalf("hint %s: the sender was told held/%q, want held/%q", tc.hint, d, tc.want)
		}
		if _, has := got[0]["detail"]; tc.want == "" && has {
			t.Fatalf("hint %s: a detail where none was predicted: %v", tc.hint, got[0])
		}
	}
}
