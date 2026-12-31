//go:build unix

package proxy

import (
	"syscall"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func TestHostChannelRequests(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fds[1])
	p := &Proxy{ID: "p-test", State: t.TempDir()}
	h := NewHostHold(p, fds[0])
	defer h.conn.Close()
	cases := map[string]string{
		`{"op": "ping", "rid": 7}`:                      `{"op": "ping", "rid": 7, "ok": true}`,
		`{"op": "list", "rid": "r1"}`:                   `{"op": "list", "rid": "r1", "ok": true, "held": []}`,
		`{"op": "deliver", "id": "nope", "rid": true}`:  `{"op": "deliver", "ok": false, "err": "bad_request"}`,
		`{"op": "decline", "id": "h_0123456789abcdef"}`: `{"op": "decline", "ok": false, "err": "unknown"}`,
		`[1]`:       `{"ok": false, "err": "bad_request"}`,
		`{"op": 5}`: `{"op": null, "ok": false, "err": "bad_request"}`,
	}
	for in, want := range cases {
		if got := pyjson.Dumps(h.request([]byte(in))); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
	if h.Refusal() != "" {
		t.Error("an open channel with room takes a message")
	}
}
