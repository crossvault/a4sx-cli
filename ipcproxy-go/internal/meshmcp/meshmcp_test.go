package meshmcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestServeStdioProtocol(t *testing.T) {
	tools := []ToolDef{
		{Name: "status", Description: "desc", InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}},
	}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/list"}`,
		`{not-json`,
		`[1,2,3]`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"boom","arguments":{}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	err := ServeStdio(strings.NewReader(in), &out, ServerConfig{
		Tools: tools,
		CallTool: func(name string, args map[string]any) (string, bool) {
			if name == "boom" {
				panic("kaboom")
			}
			return "ok:" + name, false
		},
		OnPanic: func(_ any) string { return "recovered" },
	})
	if err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 replies (notification & malformed lines silent), got %d: %q", len(lines), out.String())
	}
	var got []map[string]any
	for _, l := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad JSON reply %q: %v", l, err)
		}
		got = append(got, m)
	}
	if got[0]["result"].(map[string]any)["protocolVersion"] != "2025-06-18" {
		t.Fatalf("init reply: %v", got[0])
	}
	if int(got[4]["error"].(map[string]any)["code"].(float64)) != -32601 {
		t.Fatalf("unknown method error: %v", got[4])
	}
	panicRes := got[5]["result"].(map[string]any)
	if panicRes["isError"] != true || panicRes["content"].([]any)[0].(map[string]any)["text"] != "recovered" {
		t.Fatalf("panic recovery reply: %v", got[5])
	}
}

func TestAttachClientHeadersAndEndpoints(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" {
			t.Errorf("unexpected Origin header: %q", r.Header.Get("Origin"))
		}
		if r.Header.Get("Authorization") != "Bearer tok123" {
			t.Errorf("bad auth: %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("X-A4sx-Host") != "42:999" {
			t.Errorf("bad host header: %q", r.Header.Get("X-A4sx-Host"))
		}
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"peers":["bob"]}`))
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	cli := NewAttachClient(5 * time.Second)
	ep := Endpoint{Port: port, Token: "tok123", Host: "42:999"}

	if code, ans, err := cli.Status(ep); err != nil || code != 200 || ans["ok"] != true {
		t.Fatalf("Status: code=%d ans=%v err=%v", code, ans, err)
	}
	if code, ans, err := cli.Peers(ep); err != nil || code != 200 || ans["ok"] != true {
		t.Fatalf("Peers: code=%d ans=%v err=%v", code, ans, err)
	}
	if code, ans, err := cli.PeersDetail(ep); err != nil || code != 200 || ans["ok"] != true {
		t.Fatalf("PeersDetail: code=%d ans=%v err=%v", code, ans, err)
	}
	if code, ans, sent, err := cli.Send(ep, map[string]any{"to": "bob", "text": "hi"}); err != nil || code != 200 || !sent || ans["ok"] != true {
		t.Fatalf("Send: code=%d ans=%v sent=%v err=%v", code, ans, sent, err)
	}
	if code, ans, err := cli.ReadMessage(ep, "m_1"); err != nil || code != 200 || ans["ok"] != true {
		t.Fatalf("ReadMessage: code=%d ans=%v err=%v", code, ans, err)
	}
	want := []string{"GET /v1/status", "GET /v1/peers", "GET /v1/peers?detail=1", "POST /v1/send", "GET /v1/message/m_1"}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("seen=%v want=%v", seen, want)
	}
}

// TestStatusNeverRequestsDetailLinksAndOmitsLinkList verifies that AttachClient.Status
// and an MCP `status` tool backed by it never request `?detail=links` and never return
// `link_list` against a proxy `/v1/status` handler that emits `link_list` only on opt-in.
func TestStatusNeverRequestsDetailLinksAndOmitsLinkList(t *testing.T) {
	var mu sync.Mutex
	var statusQueries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/status" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		statusQueries = append(statusQueries, r.URL.RawQuery)
		mu.Unlock()
		resp := map[string]any{
			"cell":  "erin",
			"mesh":  "up",
			"links": 1,
		}
		if r.URL.Query().Get("detail") == "links" {
			resp["link_list"] = []map[string]any{
				{"name": "bob", "state": "up", "via": "lan", "last_seen": 1700000000},
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	cli := NewAttachClient(5 * time.Second)
	ep := Endpoint{Port: port, Token: "tok123", Host: "42:999"}

	in := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{}}}` + "\n"
	var out bytes.Buffer
	err := ServeStdio(strings.NewReader(in), &out, ServerConfig{
		Tools: []ToolDef{
			{Name: "status", Description: "status", InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}},
		},
		CallTool: func(name string, _ map[string]any) (string, bool) {
			if name != "status" {
				return "unknown", true
			}
			code, ans, err := cli.Status(ep)
			if err != nil || code != http.StatusOK || ans == nil {
				return "failed", true
			}
			b, err := json.Marshal(ans)
			if err != nil {
				return "marshal_error", true
			}
			return string(b), false
		},
	})
	if err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}

	var rpcResp map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &rpcResp); err != nil {
		t.Fatalf("bad JSON-RPC reply %q: %v", out.String(), err)
	}
	res, _ := rpcResp["result"].(map[string]any)
	if res["isError"] != false {
		t.Fatalf("MCP status tool returned error: %v", rpcResp)
	}
	content, _ := res["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("expected 1 content item, got %v", rpcResp)
	}
	txt, _ := content[0].(map[string]any)["text"].(string)
	var body map[string]any
	if err := json.Unmarshal([]byte(txt), &body); err != nil {
		t.Fatalf("status tool text not JSON %q: %v", txt, err)
	}
	if _, leaked := body["link_list"]; leaked {
		t.Fatalf("MCP status output must not contain link_list, got %v", body["link_list"])
	}
	if body["links"] != float64(1) {
		t.Fatalf("MCP status missing links=1: %v", body)
	}

	mu.Lock()
	gotQueries := append([]string(nil), statusQueries...)
	mu.Unlock()
	if len(gotQueries) != 1 || gotQueries[0] != "" {
		t.Fatalf("AttachClient.Status must never request ?detail=links; saw queries=%q", gotQueries)
	}

	// Sanity check: the same handler DOES emit link_list when ?detail=links is explicitly requested.
	code, optIn, _, err := cli.Do(ep, http.MethodGet, "/v1/status?detail=links", nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("opt-in detail=links check failed: code=%d err=%v", code, err)
	}
	if ll, ok := optIn["link_list"].([]any); !ok || len(ll) != 1 {
		t.Fatalf("expected handler to return link_list on ?detail=links, got %v", optIn)
	}
}

// rawServer answers each connection with reply after it read a whole request, and counts the requests by method.
func rawServer(t *testing.T, reply func(net.Conn)) (Endpoint, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				_, _ = io.ReadAll(req.Body)
				mu.Lock()
				seen = append(seen, req.Method)
				mu.Unlock()
				reply(c)
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return Endpoint{Port: ln.Addr().(*net.TCPAddr).Port, Token: "t"}, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func okReply(c net.Conn) {
	_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
}

// A send that was written is never written again, whatever happened to its answer; one that never left is tried once
// more on the restarted proxy. Reads may run twice.
func TestDoOnce(t *testing.T) {
	lost := map[string]func(net.Conn){
		"slow":           func(net.Conn) { time.Sleep(900 * time.Millisecond) },
		"cut after body": func(net.Conn) {},
		"answer cut":     func(c net.Conn) { _, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{\"ok\"") },
	}
	lost["answer slow"] = func(c net.Conn) { lost["answer cut"](c); time.Sleep(900 * time.Millisecond) }
	body := map[string]any{"to": "bob", "text": "hi"}
	client := func() *AttachClient { return NewAttachClient(300 * time.Millisecond) }
	for name, reply := range lost {
		t.Run(name, func(t *testing.T) {
			ep, seen := rawServer(t, reply)
			good, seen2 := rawServer(t, okReply)
			restarts := 0
			restart := func() (Endpoint, bool) { restarts++; return good, true }
			_, _, maybe, err := client().DoOnce(ep, http.MethodPost, "/v1/send", body, false, restart)
			if err == nil || !maybe || restarts != 0 || len(seen()) != 1 || len(seen2()) != 0 {
				t.Errorf("send: maybe=%v err=%v restarts=%d first=%v second=%v", maybe, err, restarts, seen(), seen2())
			}
			if want := map[string]string{"slow": "TimeoutError", "answer slow": "TimeoutError"}[name]; want != "" && MaybeWhy(0, err) != want {
				t.Errorf("why %q, want %q", MaybeWhy(0, err), want)
			}
			code, ans, maybe, err := client().DoOnce(ep, http.MethodGet, "/v1/peers", nil, true, restart)
			if err != nil || maybe || code != 200 || ans["ok"] != true || restarts != 1 || len(seen2()) != 1 {
				t.Errorf("read: code=%d ans=%v maybe=%v err=%v restarts=%d", code, ans, maybe, err, restarts)
			}
		})
	}
	for status, want := range map[string]bool{"500 X": true, "503 X": true, "404 X": false, "409 X": false} {
		for _, n := range []string{"2", "99"} { // whole, and cut
			ep, seen := rawServer(t, func(c net.Conn) {
				_, _ = io.WriteString(c, "HTTP/1.1 "+status+"\r\nContent-Length: "+n+"\r\nConnection: close\r\n\r\n{}")
			})
			code, _, maybe, err := client().DoOnce(ep, http.MethodPost, "/v1/send", body, false, func() (Endpoint, bool) {
				t.Errorf("%s: restarted", status)
				return ep, true
			})
			if maybe != want || len(seen()) != 1 || (want && MaybeWhy(code, err) != "HTTP "+status[:3]) {
				t.Errorf("%s: maybe=%v posts=%v why=%q", status, maybe, seen(), MaybeWhy(code, err))
			}
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0") // a port where nobody listens
	if err != nil {
		t.Fatal(err)
	}
	down := Endpoint{Port: ln.Addr().(*net.TCPAddr).Port, Token: "t"}
	_ = ln.Close()
	good, seen := rawServer(t, okReply)
	code, _, maybe, err := client().DoOnce(down, http.MethodPost, "/v1/send", body, false, func() (Endpoint, bool) { return good, true })
	if err != nil || maybe || code != 200 || len(seen()) != 1 {
		t.Errorf("refused, restarted: code=%d maybe=%v err=%v posts=%v", code, maybe, err, seen())
	}
	slow, seen := rawServer(t, lost["slow"])
	_, _, maybe, err = client().DoOnce(down, http.MethodPost, "/v1/send", body, false, func() (Endpoint, bool) { return slow, true })
	if err == nil || !maybe || len(seen()) != 1 {
		t.Errorf("refused, then slow: maybe=%v err=%v posts=%v", maybe, err, seen())
	}
	_, _, maybe, err = client().DoOnce(down, http.MethodPost, "/v1/send", body, false, func() (Endpoint, bool) { return down, false })
	if err == nil || maybe {
		t.Errorf("refused, not restarted: maybe=%v err=%v", maybe, err)
	}
}

func TestAttachClientLoopbackValidationAndMsgID(t *testing.T) {
	cli := NewAttachClient(2 * time.Second)
	ep := Endpoint{Port: 12345, Token: "secret-tok"}

	// Reject non-slash, double-slash, and host-override paths before issuing any HTTP request.
	for _, badPath := range []string{"@evil.com/", "//evil.com/", "v1/status", "", ":80@evil.com/x"} {
		if _, _, sent, err := cli.DoRaw(ep, http.MethodGet, badPath, nil); err == nil || sent {
			t.Fatalf("DoRaw(%q) expected error & sent=false, got sent=%v err=%v", badPath, sent, err)
		}
	}

	// Reject invalid ports.
	for _, badPort := range []int{0, -1, 65536, 70000} {
		badEP := Endpoint{Port: badPort, Token: "secret-tok"}
		if _, _, sent, err := cli.DoRaw(badEP, http.MethodGet, "/v1/status", nil); err == nil || sent {
			t.Fatalf("DoRaw(port=%d) expected error & sent=false, got sent=%v err=%v", badPort, sent, err)
		}
	}

	// Reject traversal / delimiter msgIDs in both ReadMessage and ReadMessageRaw.
	for _, badID := range []string{"", ".", "..", "a/b", `a\b`, "a?b", "a?x=1", "a#frag", "a b", "a\tb", "a\nb", "a\rb"} {
		if _, _, err := cli.ReadMessage(ep, badID); err == nil {
			t.Fatalf("ReadMessage(%q) expected error", badID)
		}
		if _, _, err := cli.ReadMessageRaw(ep, badID); err == nil {
			t.Fatalf("ReadMessageRaw(%q) expected error", badID)
		}
	}
}

func TestAttachClientRefusesRedirectIgnoresProxyAndBoundsBody(t *testing.T) {
	var redirectHits int
	var redirectMu sync.Mutex
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectMu.Lock()
		redirectHits++
		redirectMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	var proxyHits int
	var proxyMu sync.Mutex
	proxyTrap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyMu.Lock()
		proxyHits++
		proxyMu.Unlock()
		w.WriteHeader(http.StatusTeapot)
	}))
	defer proxyTrap.Close()

	t.Setenv("HTTP_PROXY", proxyTrap.URL)
	t.Setenv("http_proxy", proxyTrap.URL)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/redirect":
			http.Redirect(w, r, targetSrv.URL+"/steal", http.StatusFound)
		case "/v1/big":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), 256))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	ep := Endpoint{Port: port, Token: "bearer-secret"}

	// 1. Default zero-value AttachClient reuses shared defaultLoopbackHTTPClient (no per-call transport leak).
	var zeroCli AttachClient
	if zeroCli.httpClient() != zeroCli.httpClient() || zeroCli.httpClient() != defaultLoopbackHTTPClient {
		t.Fatalf("zero-value AttachClient must reuse package default loopback http.Client")
	}

	// 2. Ignores HTTP_PROXY and reaches loopback directly.
	cli := NewAttachClient(5 * time.Second)
	if code, ans, err := cli.Status(ep); err != nil || code != http.StatusOK || ans["ok"] != true {
		t.Fatalf("Status with HTTP_PROXY set failed: code=%d ans=%v err=%v", code, ans, err)
	}
	proxyMu.Lock()
	gotProxyHits := proxyHits
	proxyMu.Unlock()
	if gotProxyHits != 0 {
		t.Fatalf("AttachClient routed through HTTP_PROXY (%d hits)", gotProxyHits)
	}

	// 3. Refuses 302 redirect (returns 302 directly, never hits redirect target or leaks Authorization).
	code, _, _, err := cli.DoRaw(ep, http.MethodGet, "/v1/redirect", nil)
	if err != nil || code != http.StatusFound {
		t.Fatalf("expected 302 without following redirect, got code=%d err=%v", code, err)
	}
	redirectMu.Lock()
	gotRedirectHits := redirectHits
	redirectMu.Unlock()
	if gotRedirectHits != 0 {
		t.Fatalf("AttachClient followed 302 redirect (%d hits)", gotRedirectHits)
	}

	// 4. Rejects response body exceeding MaxBodyBytes with "bad_response".
	cli.MaxBodyBytes = 64
	if code, _, _, err := cli.DoRaw(ep, http.MethodGet, "/v1/big", nil); err == nil || err.Error() != "bad_response" || code != http.StatusOK {
		t.Fatalf("expected bad_response on >MaxBodyBytes body, got code=%d err=%v", code, err)
	}
}

func TestServeStdioHardeningAndEdgeCases(t *testing.T) {
	// 1. Nil reader or writer returns an error instead of panicking.
	var sink bytes.Buffer
	if err := ServeStdio(nil, &sink, ServerConfig{}); err == nil {
		t.Fatalf("ServeStdio(nil, w) expected error")
	}
	if err := ServeStdio(strings.NewReader(""), nil, ServerConfig{}); err == nil {
		t.Fatalf("ServeStdio(r, nil) expected error")
	}

	// 2. Oversized line > MaxLineBytes followed by valid request recovers cleanly;
	//    64-bit integer id (>2^53) round-trips without float64 loss;
	//    Tools: nil returns [] instead of null;
	//    non-object arguments returns -32602;
	//    null/omitted arguments succeeds;
	//    oversized/control-char unknown method is sanitized and capped at 128 runes.
	oversizedLine := `{"jsonrpc":"2.0","id":99,"method":"ping","pad":"` + strings.Repeat("x", 640) + `"}`
	badMethod := "\x1b[31m\u202e" + "evil\r\n\x00" + strings.Repeat("m", 200)
	badMethodJSON, _ := json.Marshal(badMethod)

	in := strings.Join([]string{
		oversizedLine,
		`{"jsonrpc":"2.0","id":9007199254740993,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"echo","arguments":[1,2,3]}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"echo","arguments":"not-obj"}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"echo","arguments":null}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"echo"}}`,
		`{"jsonrpc":"2.0","id":999,"method":"ping"} trailing`,
		`{"jsonrpc":"2.0","id":15,"method":` + string(badMethodJSON) + `}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	err := ServeStdio(strings.NewReader(in), &out, ServerConfig{
		MaxLineBytes:     512,
		UnknownMethodFmt: "Unknown method: %s",
		Tools:            nil,
		CallTool: func(name string, args map[string]any) (string, bool) {
			return "called:" + name, false
		},
	})
	if err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 replies (1 oversized + 1 trailing-text ignored, 7 valid), got %d:\n%s", len(lines), out.String())
	}

	// Reply 0: 64-bit integer id preserved verbatim.
	if !strings.Contains(lines[0], `"id":9007199254740993`) {
		t.Fatalf("64-bit integer id lost precision: %s", lines[0])
	}

	// Reply 1: Tools: nil serialized as [] never null.
	if !strings.Contains(lines[1], `"tools":[]`) {
		t.Fatalf("tools/list with Tools:nil must emit [], got: %s", lines[1])
	}

	// Replies 2 & 3: non-object arguments return JSON-RPC -32602.
	for _, idx := range []int{2, 3} {
		var resp map[string]any
		if err := json.Unmarshal([]byte(lines[idx]), &resp); err != nil {
			t.Fatalf("reply %d invalid JSON: %v", idx, err)
		}
		errObj, _ := resp["error"].(map[string]any)
		if errObj == nil || int(errObj["code"].(float64)) != -32602 {
			t.Fatalf("reply %d expected -32602 invalid params, got: %s", idx, lines[idx])
		}
	}

	// Replies 4 & 5: null and omitted arguments still invoke CallTool cleanly.
	for _, idx := range []int{4, 5} {
		if !strings.Contains(lines[idx], `"text":"called:echo"`) {
			t.Fatalf("reply %d expected called:echo, got: %s", idx, lines[idx])
		}
	}

	// Reply 6: unknown method message stripped of control/bidi chars and capped at 128 runes.
	var unk map[string]any
	if err := json.Unmarshal([]byte(lines[6]), &unk); err != nil {
		t.Fatalf("reply 6 invalid JSON: %v", err)
	}
	errObj, _ := unk["error"].(map[string]any)
	msg, _ := errObj["message"].(string)
	if strings.ContainsAny(msg, "\x1b\r\n\x00\u202e") {
		t.Fatalf("unknown method error leaked control/bidi chars: %q", msg)
	}
	echoed := strings.TrimPrefix(msg, "Unknown method: ")
	if len([]rune(echoed)) > 128 {
		t.Fatalf("unknown method echo exceeded 128 runes (%d): %q", len([]rune(echoed)), echoed)
	}
}
