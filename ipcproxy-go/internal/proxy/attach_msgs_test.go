package proxy

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// #3343: the store keeps the newest attachMsgsKeep messages and at most attachMsgsBytes, reads by id or by a unique
// short reference, and refuses a bad id; nothing outside its folder is read.
func TestAttachMessageStoreKeepsTheNewestAndReadsThem(t *testing.T) {
	p := &Proxy{Agent: "bob"}
	ep := newAttachEndpoint(p, t.TempDir(), "ins_"+strings.Repeat("c", 32))
	put := func(i int, size int) {
		ep.storeMessage(pyjson.Obj{{K: "msg_id", V: fmt.Sprintf("m%03d", i)}, {K: "from", V: "alice"}, {K: "to", V: "bob"},
			{K: "mesh", V: "gotest-isl"}, {K: "received_at", V: "2026-12-19T00:00:00Z"}, {K: "raw", V: strings.Repeat("x", size)}})
	}
	for i := 0; i < attachMsgsKeep+6; i++ {
		put(i, 10)
	}
	ents, _ := os.ReadDir(ep.msgsDir())
	if len(ents) != attachMsgsKeep {
		t.Fatalf("kept %d, want %d", len(ents), attachMsgsKeep)
	}
	if m := ep.readMessage("m069"); m == nil || mustStr(m, "body") != "> xxxxxxxxxx" {
		t.Fatalf("newest: %v", m)
	}
	// big ones push the total under the byte cap
	for i := 100; i < 106; i++ {
		put(i, 60*1024)
	}
	var total int64
	ents, _ = os.ReadDir(ep.msgsDir())
	for _, e := range ents {
		fi, _ := e.Info()
		total += fi.Size()
	}
	if total > attachMsgsBytes {
		t.Fatalf("store holds %d bytes", total)
	}
	if ep.readMessage("m105") == nil {
		t.Fatal("the newest big one went")
	}
	for _, bad := range []string{"", "../x", "a b", strings.Repeat("a", 129), "000000000000"} {
		if ep.readMessage(bad) != nil {
			t.Errorf("%q read", bad)
		}
	}
	ep.storeMessage(pyjson.Obj{{K: "msg_id", V: "bad id"}, {K: "raw", V: "x"}})
	if _, err := os.Stat(ep.msgPath("bad id")); err == nil {
		t.Fatal("a bad id was stored")
	}
}

func mustStr(o pyjson.Obj, k string) string {
	v, _ := o.Get(k)
	s, _ := v.(string)
	return s
}
