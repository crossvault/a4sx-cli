//go:build !windows

package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// A queued reply that the receiver refuses once and then takes counts once at both ends, all the way: the sender's queue
// and drain, a mesh link, the receiver's limits and session, and its answer back. The same case as
// tests/test_ipc_proxy_reply_resend.py.

// wire gives the cell's mesh link a connection. What the cell sends goes to sent, one frame at a time.
func (c *denyCell) wire(t *testing.T, sent func(raw []byte)) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	near, far := net.Pipe()
	ml := c.link.MeshLink
	ml.Conn = tls.Client(near, &tls.Config{InsecureSkipVerify: true})
	f := reflect.ValueOf(ml).Elem().FieldByName("alive")
	(*atomic.Bool)(unsafe.Pointer(f.UnsafeAddr())).Store(true)
	now := time.Now().Unix()
	setMode(c.mesh, "tokenExp", now+600)
	ml.Claims().Exp = now + 600
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		srv := tls.Server(far, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}})
		c.sup = &supervisor{gid: goid()} // the frames for the other cell are handled here
		for {
			fr, err := mesh.ReadFrame(srv, 0)
			if err != nil {
				return
			}
			if raw, err := json.Marshal(fr["m"]); err == nil && fr["t"] == "msg" {
				sent(raw)
			}
		}
	}()
	t.Cleanup(func() { _ = near.Close(); _ = far.Close(); <-ended })
}

// otherEnd: both test cells are «bob» talking to «peer», so each one's names are swapped on the way to the other.
var otherEnd = strings.NewReplacer(denyAid, denyMeAid, denyMeAid, denyAid, `"bob"`, `"peer"`, `"peer"`, `"bob"`,
	"ins_"+denyHex, "ins_"+strings.Repeat("1", 32), "ins_"+strings.Repeat("1", 32), "ins_"+denyHex)

func TestAQueuedReplyRefusedOnceCountsOnce(t *testing.T) {
	for what, tc := range map[string]struct {
		refuse func(b *denyCell) (again func())
		nack   string
		log    string // in the receiver's log: which limit it was
	}{
		"the limit of the link": {func(b *denyCell) func() {
			was := b.link.bucket
			b.link.bucket = NewBucket(0, 0)
			return func() { b.link.bucket = was }
		}, "rate_limited ", ""},
		"the limit of all links": {func(b *denyCell) func() {
			was := b.inbound
			b.inbound = NewBucket(0, 0)
			return func() { b.inbound = was }
		}, "rate_limited ", `"ev": "rate_limited_total"`},
		"not ready": {func(b *denyCell) func() {
			was := b.sessions
			b.sessions, b.recCache = t.TempDir(), map[string]recCached{}
			return func() { b.sessions, b.recCache = was, map[string]recCached{} }
		}, "offline not_ready", ""},
	} {
		for _, before := range []int{0, 17} { // with 17 the three below are the last ones of the conversation
			t.Run(fmt.Sprintf("%s, %d before", what, before), func(t *testing.T) {
				a, b := convCell(t, answersOnly), convCell(t, asksOnly)
				a.mesh.Convs.Seen(convPeer, convID)
				b.mesh.Convs.Start(convPeer, func() string { return convID })
				for range before {
					a.mesh.Convs.Reply(convPeer)
					b.mesh.Convs.Accept(convPeer, convID)
				}
				clk := &clock{t: 5000}
				a.testMono = clk.now
				a.harnessOn.Store(true)
				a.routes[denyAid].Caps = map[string]bool{"rcpt": true, "ttl": true, DupRcptCap: true}
				b.link.bucket, b.inbound = NewBucket(100, 100), NewBucket(100, 100)
				got := harnessThatTakesAll(t, b)

				var came, nacks []string
				a.wire(t, func(raw []byte) {
					var fr map[string]any
					_ = json.Unmarshal(raw, &fr)
					came = append(came, fmt.Sprint(fr["msg_id"], " ", fr["conv"] == convID, " ", fr["reply"]))
					if fr["msg_id"] == "M1" && len(nacks) == 0 {
						defer tc.refuse(b)()
					}
					b.oneFrame(b.link, []byte(otherEnd.Replace(string(raw))))
				})
				b.wire(t, func(raw []byte) {
					var fr map[string]any
					if _ = json.Unmarshal(raw, &fr); fr["op"] == "nack" {
						detail, _ := fr["detail"].(string)
						nacks = append(nacks, fmt.Sprint(fr["msg_id"], " ", fr["reason"], " ", detail))
					}
					a.oneFrame(a.link, []byte(otherEnd.Replace(string(raw))))
				})
				for _, mid := range []string{"M0", "M1", "M2"} {
					if !a.queueOffline("peer", denyAid, "hello", mid, 0, 0, "", false, false, 0, 0) {
						t.Fatal("not queued")
					}
				}
				a.drainQueue("peer")
				a.mu.Lock()
				waits := len(a.queues["peer"])
				a.mu.Unlock()
				if waits != 2 {
					t.Fatalf("%d wait after the refusal, want M1 and M2", waits)
				}
				for range 50 {
					clk.step(1)
					for _, name := range a.queueDue() {
						a.drainQueue(name)
					}
				}

				// every answer has been read: the drain waits for each
				if want := []string{"M0 true true", "M1 true true", "M1 true true", "M2 true true"}; !slices.Equal(came, want) {
					t.Errorf("came %q, want %q", came, want)
				}
				if want := []string{"M1 " + tc.nack}; !slices.Equal(nacks, want) {
					t.Errorf("refused %q, want %q", nacks, want)
				}
				if !strings.Contains(cellLog(b.Proxy), tc.log) {
					t.Errorf("another limit refused it")
				}
				if n := got.Load(); n != 3 || len(a.queues["peer"]) != 0 || len(ended(a.Proxy)) != 0 {
					t.Errorf("%d reached the session, %d still wait, ended %q", n, len(a.queues["peer"]), ended(a.Proxy))
				}
				sent := 0
				for ok := true; ok; sent++ {
					_, _, ok = a.mesh.Convs.Reply(convPeer)
				}
				if left := sent - 1; left != 17-before {
					t.Errorf("the sender may send %d more, want %d", left, 17-before)
				}
				if left := b.left(convID); left != 17-before {
					t.Errorf("the receiver takes %d more, want %d", left, 17-before)
				}
			})
		}
	}
}
