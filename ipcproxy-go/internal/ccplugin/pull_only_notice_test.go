package ccplugin

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestCCPluginSendReturnsNonErrorPullOnlyNotice(t *testing.T) {
	const wantNotice = "[a4sx ipc-proxy notice] Sent to \u00abchatgpt-desk\u00bb. That cell only looks when its person asks it to."
	var gotNotices bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/send" {
			w.WriteHeader(404)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotNotices, _ = body["notices"].(bool)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":     true,
			"msg_id": "01PULLONLY01.L1",
			"notice": map[string]any{
				"text":   wantNotice,
				"failed": false,
			},
		})
	}))
	t.Cleanup(srv.Close)
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	st := &proxyState{
		InstanceID: "ins_CCPullOnly01",
		Port:       port,
		Token:      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	text, isErr := sendViaProxy(st, HostIdentity{PID: 1234, Start: "s1"}, "a4sx", "cc-cell", "chatgpt-desk", "ping")
	if !gotNotices {
		t.Fatal("ccplugin /v1/send must send notices:true")
	}
	if isErr {
		t.Fatalf("pull-only notice must be non-error (isErr=false), got isErr=true text=%q", text)
	}
	want := "Sent to \u00abchatgpt-desk\u00bb. That cell only looks when its person asks it to.\n[a4sx ipc-proxy notice]"
	if text != want { // what happened first, a4sx's mark last
		t.Fatalf("text = %q, want %q", text, want)
	}
}

// What the tool says for each `state` of the proxy's answer; one it doesn't know, or none (an older proxy): not confirmed.
func TestCCPluginSendSaysWhatTheProxyKnows(t *testing.T) {
	state := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ans := map[string]any{"ok": true, "msg_id": "01STATE.L1"}
		if state != "" {
			ans["state"] = state
		}
		_ = json.NewEncoder(w).Encode(ans)
	}))
	t.Cleanup(srv.Close)
	st := &proxyState{InstanceID: "ins_CCState01", Port: srv.Listener.Addr().(*net.TCPAddr).Port, Token: "t"}
	const unconfirmed = "not confirmed yet: a4sx has your message for «bob». Don't send it again; an answer, if any, comes as a message to you."
	for s, want := range map[string]string{
		"delivered":    "delivered to «bob»; its answer, if any, comes as a message to you.",
		"cant_confirm": "sent to «bob». Its a4sx is too old to confirm messages; an answer, if any, comes as a message to you.",
		"unconfirmed":  unconfirmed, "": unconfirmed, "something new": unconfirmed,
	} {
		state = s
		if text, isErr := sendViaProxy(st, HostIdentity{PID: 1234, Start: "s1"}, "a4sx", "cc-cell", "bob", "ping"); isErr || text != want {
			t.Errorf("%q: %v %q", s, isErr, text)
		}
	}
}
