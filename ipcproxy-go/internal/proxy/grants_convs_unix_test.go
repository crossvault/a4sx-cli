//go:build !windows

package proxy

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Through onMsg with a harness that takes everything: 20 replies with ids of their own get in, the 21st is refused.
func TestTheTwentyFirstReplyIsRefused(t *testing.T) {
	c := convCell(t, asksOnly)
	c.sup, c.inbound, c.link.bucket = &supervisor{gid: goid()}, NewBucket(1000, 6000), NewBucket(1000, 6000)
	got := harnessThatTakesAll(t, c)
	id := c.mesh.Convs.Start(convPeer, ULID)
	for i := range 23 {
		c.onMsg(c.link, map[string]any{"msg_id": "M" + strconv.Itoa(i), "origin_proxy": c.link.Peer, "body": "hello", "conv": id,
			"reply": true, "from": map[string]any{"aid": denyAid, "name": "peer"}, "to": map[string]any{"aid": denyMeAid},
			"hop": map[string]any{"count": float64(1), "path": []any{c.link.Peer}}}, &msgMarks{})
	}
	if n := got.Load(); n != 20 {
		t.Errorf("%d reached the harness, want 20", n)
	}
	if r := c.reasons("in"); !slices.Equal(r, []string{"reply_closed", "reply_closed", "reply_closed"}) {
		t.Errorf("refused %q", r)
	}
}

// harnessThatTakesAll gives the cell a session whose inbox answers every message, and counts them.
func harnessThatTakesAll(t *testing.T, c *denyCell) *atomic.Int32 {
	t.Helper()
	dir, err := os.MkdirTemp("", "h") // a socket's path must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	inbox := filepath.Join(dir, "in.sock")
	ln, err := net.Listen("unix", inbox)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	n := &atomic.Int32{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if line, _ := bufio.NewReader(conn).ReadString('\n'); line != "" {
				n.Add(1)
			}
			_, _ = conn.Write([]byte("{}\n"))
			_ = conn.Close()
		}
	}()
	me := os.Getpid()
	st, err := pf.ProcStart(me)
	if err != nil {
		t.Skip("no process start time here:", err)
	}
	rec, _ := json.Marshal(map[string]any{"pid": me, "procStart": st, "cwd": dir, "messagingSocketPath": inbox, "name": "bob"})
	if err := os.WriteFile(filepath.Join(c.sessions, strconv.Itoa(me)+".json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	c.harnessPid, c.recCache = me, map[string]recCached{}
	c.mirrors["peer"] = &Mirror{Sock: filepath.Join(dir, "m.sock"), Aid: denyAid, dead: make(chan struct{}), Deliver: true}
	return n
}
