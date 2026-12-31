package proxy

import (
	"sync"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func newLinkTestProxy(t *testing.T, linkQueue int) *Proxy {
	t.Helper()
	p := &Proxy{
		conf:  map[string]any{"link_queue": linkQueue},
		rate:  RateConf(nil),
		ID:    "p-test",
		State: t.TempDir(),
	}
	t.Cleanup(func() {
		p.logMu.Lock()
		if p.logFh != nil {
			_ = p.logFh.Close()
			p.logFh = nil
		}
		p.logMu.Unlock()
	})
	return p
}

func TestShutdownBothWithNilConnDoesNotPanic(t *testing.T) {
	shutdownBoth(nil)
}

func TestLinkCloseWithNilConnDoesNotPanic(t *testing.T) {
	var nilLink *Link
	nilLink.Close()

	var zeroLink Link
	zeroLink.Close()

	p := newLinkTestProxy(t, 4)
	l := newLink(p, "p-x", nil, nil)
	l.Close()
	l.Close()
	if l.Alive() {
		t.Fatal("expected link to be dead after Close")
	}
	select {
	case <-l.done:
	default:
		t.Fatal("expected l.done to be closed")
	}
}

func TestLinkSendOverflowAndConcurrentCloseWithNilConn(t *testing.T) {
	p := newLinkTestProxy(t, 2)
	l := newLink(p, "p-x", nil, nil)
	fr := pyjson.Obj{{"v", V}, {"op", "rcpt"}, {"msg_id", "m-1"}, {"status", "inbox"}}

	if !l.Send(fr) {
		t.Fatal("expected first send to queue")
	}
	if !l.Send(fr) {
		t.Fatal("expected second send to queue")
	}
	if l.Send(fr) {
		t.Fatal("expected third send to overflow and close link")
	}
	if l.Alive() {
		t.Fatal("expected link to be dead after queue overflow")
	}

	// Concurrent Send + Close on a nil-conn link must neither panic nor race.
	l2 := newLink(p, "p-x", nil, nil)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 64; i++ {
				l2.Send(fr)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 16; i++ {
			l2.Close()
		}
	}()
	wg.Wait()
	if l2.Alive() {
		t.Fatal("expected l2 to be dead")
	}
}
