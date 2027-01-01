package mesh

// An unexpected error in one part of a cell's mesh connection: exactly that part is started again. Before, a panic in any
// of them ended the whole proxy, and nobody started it again. Python twin: tests/test_ipc_proxy_mesh_parts.py.

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func quickParts(t *testing.T) {
	w, sl, s, l := partWaits, partSlow, partSettled, partLockWait
	partWaits, partSlow = []time.Duration{20 * time.Millisecond}, 20*time.Millisecond
	partSettled, partLockWait = 150*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { partWaits, partSlow, partSettled, partLockWait = w, sl, s, l })
}

// panicHost is a host whose Event panics the first time it's told of `on`.
type panicHost struct {
	*stubHost
	on   string
	left atomic.Int32
}

func (h *panicHost) Event(ev string, kv ...any) {
	h.stubHost.Event(ev, kv...)
	if ev == h.on && h.left.Add(-1) >= 0 {
		panic("unexpected")
	}
}

func TestPartRelayDialErrorIsTriedAgain(t *testing.T) {
	quickParts(t)
	r := newRelayFirstRig(t, true, time.Millisecond, false, 0.05)
	r.m.testAsk = func(string) string { return "" }
	dial := r.m.testDialWS
	var n atomic.Int32
	r.m.testDialWS = func(a, b string, c map[string]string, d time.Duration) (*WSConn, error) {
		if n.Add(1) == 1 {
			panic("unexpected")
		}
		return dial(a, b, c, d)
	}
	r.m.relayFirst()
	up := func() bool { r.m.mu.Lock(); defer r.m.mu.Unlock(); return r.m.relayUp }
	if !waitRelayFirst(t, 5*time.Second, up) {
		t.Fatalf("the relay never came up again: %v", r.h.evs("mesh_part_failed"))
	}
	if ev := r.h.evs("mesh_part_failed"); len(ev) != 1 || ev[0]["reason"] != "relay" || len(r.h.evs("mesh_part_restarted")) != 1 {
		t.Fatalf("events %v", ev)
	}
}

// The relay's connection is closed and counted as down before the next one is opened, and the cell says so meanwhile.
func TestPartRelayNeverTwiceAndNeverShownAsUp(t *testing.T) {
	quickParts(t)
	partWaits = []time.Duration{150 * time.Millisecond, 150 * time.Millisecond}
	r := newRelayFirstRig(t, true, time.Millisecond, false, 0.05)
	r.m.testAsk = func(string) string { return "" }
	h := &panicHost{stubHost: r.h, on: "relay_up"}
	h.left.Store(2)
	r.m.Host = h
	var mu sync.Mutex
	open, most := 0, 0
	r.m.testDialWS = func(_, _ string, _ map[string]string, _ time.Duration) (*WSConn, error) {
		cli, srv := net.Pipe()
		mu.Lock()
		open++
		most = max(most, open)
		mu.Unlock()
		go func() {
			_, _ = io.Copy(io.Discard, srv) // until our end closed
			mu.Lock()
			open--
			mu.Unlock()
		}()
		go func() {
			p := []byte(`{"t":"ready","v":1,"frame_max":65536,"idle_s":600}`)
			_, _ = srv.Write(append([]byte{0x81, byte(len(p))}, p...))
		}()
		return &WSConn{conn: cli, raw: cli, br: bufio.NewReaderSize(cli, 64*1024), reader: NewWSReader(RelayRecvMax),
			done: make(chan struct{})}, nil
	}
	r.m.startPart("relay", r.m.relayLoop, r.m.relayFailed)
	waiting := func() bool {
		r.m.partsMu.Lock()
		defer r.m.partsMu.Unlock()
		d := r.m.partsDown["relay"]
		return d != nil && d.at.IsZero()
	}
	if !waitRelayFirst(t, 3*time.Second, waiting) {
		t.Fatal("never said that the relay part failed")
	}
	r.m.mu.Lock()
	up, ws := r.m.relayUp, r.m.relayListenWS
	r.m.mu.Unlock()
	if up || ws != nil || !reflect.DeepEqual(r.m.Restarting(), []string{"relay"}) {
		t.Fatalf("shown as up while it's down: %v %v %v", up, ws != nil, r.m.Restarting())
	}
	again := func() bool { return len(r.h.evs("relay_up")) == 3 && len(r.m.Restarting()) == 0 }
	if !waitRelayFirst(t, 5*time.Second, again) {
		t.Fatalf("relay_up %d, still shown %v", len(r.h.evs("relay_up")), r.m.Restarting())
	}
	mu.Lock()
	defer mu.Unlock()
	if most != 1 {
		t.Fatalf("%d connections at once", most)
	}
}

func TestPartBootstrapErrorIsTriedAgain(t *testing.T) {
	quickParts(t)
	m, h := liveMode(t, newLivePair(t), Config{Timing: map[string]float64{"backoff_start_s": 30}})
	var n atomic.Int32
	m.testRegDo = func(RequestOpts) RequestResult {
		if n.Add(1) <= 2 {
			panic("unexpected")
		}
		return RequestResult{Status: 500}
	}
	m.Start()
	if !waitRelayFirst(t, 5*time.Second, func() bool { return n.Load() >= 3 }) {
		t.Fatalf("tried %d times", n.Load())
	}
	if ev := h.evs("mesh_part_failed"); len(ev) != 2 || ev[1]["reason"] != "start" || ev[1]["count"] != 2 {
		t.Fatalf("events %v", ev)
	}
}

// Every loop, one error: it runs again, and a part beside it never notices.
func TestPartEachLoopOnce(t *testing.T) {
	quickParts(t)
	for _, name := range []string{"lists", "peers", "control"} {
		t.Run(name, func(t *testing.T) {
			m, h := liveMode(t, newLivePair(t), Config{Timing: map[string]float64{"ping_s": 1}})
			m.testAsk = func(string) string { return "" }
			var asked atomic.Int32
			m.testRegDo = func(RequestOpts) RequestResult { asked.Add(1); return RequestResult{Status: 500} }
			loop := map[string]func(){"lists": m.revocationsLoop, "peers": m.peersLoop, "control": m.controlLoop}[name]
			var runs, beside atomic.Int32
			m.startPart(name, func() {
				if runs.Add(1) == 1 {
					panic("unexpected")
				}
				loop()
			}, nil)
			m.startPart("beside", func() {
				beside.Add(1)
				<-m.ctx.Done()
			}, nil)
			if !waitRelayFirst(t, 3*time.Second, func() bool { return runs.Load() == 2 && (name == "control" || asked.Load() > 0) }) {
				t.Fatalf("ran %d times, asked %d times", runs.Load(), asked.Load())
			}
			if len(h.evs("mesh_part_failed")) != 1 || beside.Load() != 1 {
				t.Fatalf("failed %v, the part beside it ran %d times", h.evs("mesh_part_failed"), beside.Load())
			}
		})
	}
}

func TestPartManyInARowSlowlyAndNeverGivesUp(t *testing.T) {
	m, h := liveMode(t, newLivePair(t), Config{})
	var waits []time.Duration
	m.testSleep = func(d time.Duration) bool { waits = append(waits, d); return true }
	m.testAsk = func(string) string { return "" }
	runs := 0
	m.guarded("relay", func() {
		if runs++; runs <= 25 {
			panic("unexpected")
		}
	}, nil)
	if runs != 26 || len(h.evs("mesh_part_failed")) != 25 {
		t.Fatalf("ran %d times, %d events", runs, len(h.evs("mesh_part_failed")))
	}
	for i, w := range waits {
		full := 300 * time.Second
		if i < 5 {
			full = []time.Duration{1, 2, 5, 15, 60}[i] * time.Second
		}
		if w < full*3/4 || w > full*5/4 {
			t.Fatalf("wait %d is %v, want about %v", i+1, w, full)
		}
	}
}

func TestPartStoppedOnPurposeStaysStopped(t *testing.T) {
	m, h := liveMode(t, newLivePair(t), Config{})
	runs := 0
	m.testSleep = func(time.Duration) bool { m.stopMode("instance_revoked", "registry"); return m.ctx.Err() == nil }
	m.guarded("control", func() { runs++; panic("unexpected") }, nil)
	if runs != 1 || len(h.evs("mesh_part_restarted")) != 0 {
		t.Fatalf("ran %d times after the stop", runs)
	}
	runs = 0
	m.guarded("control", func() { runs++; panic("out of the stop itself") }, nil) // stopped already
	if runs != 1 || len(h.evs("mesh_part_failed")) != 1 {
		t.Fatalf("ran %d times, %v", runs, h.evs("mesh_part_failed"))
	}
	m2, h2 := liveMode(t, newLivePair(t), Config{})
	m2.guarded("peers", func() {}, nil) // signed out, revoked: the loop returns
	if len(h2.evs("mesh_part_failed")) != 0 {
		t.Fatal("a part that ended by itself was called failed")
	}
}

// A lock left held can't be healed: the proxy ends, where its launcher sees it, instead of hanging while it looks connected.
func TestPartALockLeftHeldEndsTheProxy(t *testing.T) {
	quickParts(t)
	was := partEnd
	t.Cleanup(func() { partEnd = was })
	ended := ""
	type end struct{}
	partEnd = func(why string) { ended = why; panic(end{}) }
	m, _ := liveMode(t, newLivePair(t), Config{})
	func() {
		defer func() { _ = recover() }()
		m.guarded("peers", func() { m.mu.Lock(); panic("unexpected") }, nil)
	}()
	m.mu.Unlock()
	if ended == "" {
		t.Fatal("went on with a lock held for good")
	}
}

func TestPartNeverStartedTwiceAndKeepsItsListener(t *testing.T) {
	m, _ := liveMode(t, newLivePair(t), Config{ListenHost: "127.0.0.1"})
	var runs atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); m.startPart("x", func() { runs.Add(1); <-m.ctx.Done() }, nil) }()
	}
	wg.Wait()
	if err := m.openListener(); err != nil {
		t.Fatal(err)
	}
	ln := m.listenLn
	if err := m.openListener(); err != nil || m.listenLn != ln {
		t.Fatalf("a second listener: %v", err)
	}
	_ = ln.Close()
	time.Sleep(50 * time.Millisecond)
	if runs.Load() != 1 {
		t.Fatalf("%d at once", runs.Load())
	}
}

// A job beside the parts (one link, one dial): its error ends that job, and its own things are tidied up.
func TestTaskErrorEndsThatJobOnly(t *testing.T) {
	m, h := liveMode(t, newLivePair(t), Config{})
	tidy := false
	m.task("link", func() { panic("unexpected") }, func() { tidy = true })
	if ev := h.evs("mesh_task_failed"); !tidy || len(ev) != 1 || ev[0]["reason"] != "link" {
		t.Fatalf("tidied %v, events %v", tidy, ev)
	}
}

// ---- who may come back (builder-clients af97e72f) -------------------------------------------------------------------

// askRig is a live mode whose registry the test answers: mint gives the answer to a token request.
func askRig(t *testing.T, mint func() RequestResult) (*Mode, *stubHost, *livePair) {
	t.Helper()
	lp := newLivePair(t)
	m, h := liveMode(t, lp, Config{})
	m.testFetchKeys = func(context.Context) bool { return true }
	m.testRegDo = func(o RequestOpts) RequestResult {
		if strings.HasSuffix(o.Path, "/credential") {
			return mint()
		}
		return RequestResult{Status: 503}
	}
	return m, h, lp
}

func TestPartRevokedBetweenTheFallAndTheRestart(t *testing.T) {
	quickParts(t)
	m, h, _ := askRig(t, func() RequestResult {
		return RequestResult{Status: 403, JSON: map[string]any{"error": map[string]any{"code": "instance_revoked", "message": "x"}}}
	})
	runs := 0
	m.guarded("relay", func() { runs++; panic("unexpected") }, nil)
	ev := h.evs("mesh_stopped")
	if runs != 1 || len(ev) != 1 || ev[0]["code"] != "instance_revoked" || ev[0]["source"] != "registry" {
		t.Fatalf("ran %d times, %v", runs, ev)
	}
}

func TestPartStoppedInTheSameMoment(t *testing.T) {
	for _, when := range []string{"before the answer", "after the answer"} {
		m, h := liveMode(t, newLivePair(t), Config{})
		m.testSleep = func(time.Duration) bool { return true }
		m.testAsk = func(string) string { m.stopMode("stopped", "proxy"); return "" }
		if when == "before the answer" {
			m.testSleep = func(time.Duration) bool { m.stopMode("stopped", "proxy"); return true }
		}
		runs := 0
		m.guarded("relay", func() { runs++; panic("unexpected") }, nil)
		if runs != 1 || len(h.evs("mesh_part_restarted")) != 0 {
			t.Fatalf("%s: ran %d times", when, runs)
		}
	}
}

// No answer is neither a yes nor a no: asked again, slower, until there is one.
func TestPartServerNotReachableThenBack(t *testing.T) {
	quickParts(t)
	m, h := liveMode(t, newLivePair(t), Config{})
	var asked, runs atomic.Int32
	m.testAsk = func(string) string {
		if asked.Add(1) < 6 {
			return "no_answer"
		}
		return ""
	}
	m.guarded("peers", func() {
		if runs.Add(1) == 1 {
			panic("unexpected")
		}
	}, nil)
	ev := h.evs("mesh_part_failed")
	if runs.Load() != 2 || asked.Load() != 6 || len(ev) != 6 || ev[5]["code"] != "no_answer" || ev[5]["count"] != 6 {
		t.Fatalf("ran %d times, asked %d times, %v", runs.Load(), asked.Load(), ev)
	}
}

// The real question, with a registry that doesn't answer: "no_answer", and the mesh mode goes on.
func TestPartAskWithoutAnAnswer(t *testing.T) {
	m, _, lp := askRig(t, func() RequestResult { return RequestResult{Status: 0} })
	if why := m.askAnew("relay"); why != "no_answer" || m.ending() {
		t.Fatalf("%q, ended %v", why, m.ending())
	}
	if err := os.Rename(lp.idA.KeyPath, lp.idA.KeyPath+".away"); err != nil {
		t.Fatal(err)
	}
	if why := m.askAnew("relay"); why != "key_missing" || m.ending() {
		t.Fatalf("without its key: %q, ended %v", why, m.ending())
	}
}

type hereHost struct {
	*stubHost
	why   string
	taken bool
	told  atomic.Int32
}

func (h *hereHost) CellHere() (string, bool) { return h.why, h.taken }
func (h *hereHost) OnMeshLocalNotice(key, text string, _ bool) {
	if key == "mesh-part-down" && strings.Contains(text, "since "+time.Now().Format("15:")) && strings.Contains(text, MeshPartWhyDiskFullText) {
		h.told.Add(1)
	}
}

func TestPartNotBoundWaitsAndAnotherProxyEnds(t *testing.T) {
	m, h := liveMode(t, newLivePair(t), Config{})
	hh := &hereHost{stubHost: h, why: "not_bound"}
	m.Host = hh
	if why := m.askAnew("relay"); why != "not_bound" || m.ending() {
		t.Fatalf("not bound: %q, ended %v", why, m.ending())
	}
	hh.taken = true
	_ = m.askAnew("relay")
	if !m.ending() || len(h.evs("mesh_stopped")) != 1 || h.evs("mesh_stopped")[0]["code"] != "cell_in_use" {
		t.Fatalf("another proxy serves the cell, and this one goes on: %v", h.evs("mesh_stopped"))
	}
}

// The same error at once each time for ten minutes: few tries, and the person hears of it once, with the time and why.
func TestPartTenMinutesOfAFullDisk(t *testing.T) {
	m, h := liveMode(t, newLivePair(t), Config{})
	hh := &hereHost{stubHost: h}
	m.Host = hh
	var at time.Duration
	m.testSleep = func(d time.Duration) bool { at += d; return true }
	m.testAsk = func(string) string { return "" }
	runs := 0
	m.guarded("control", func() {
		if runs++; at < 10*time.Minute {
			panic(&os.PathError{Op: "write", Path: "x", Err: fullDisk})
		}
	}, nil)
	if runs > 9 || hh.told.Load() != 1 || m.PartText() == "" {
		t.Fatalf("%d tries in ten minutes, told %d times", runs, hh.told.Load())
	}
}

// frameHost writes down every message that came through the link's reader and the gate.
type frameHost struct {
	*stubHost
	fmu sync.Mutex
	ids []string
}

func (h *frameHost) OnMeshFrame(_ *MeshLink, m map[string]any) {
	h.fmu.Lock()
	h.ids = append(h.ids, fmt.Sprint(m["msg_id"]))
	h.fmu.Unlock()
}

// A real link (TLS, its reader, the gate): three parts fall while messages are under way on it. Every one arrives once, in
// order, and the link is still the same one.
func TestPartMessagesUnderWayArriveOnce(t *testing.T) {
	quickParts(t)
	lp := newLivePair(t)
	m, h := liveMode(t, lp, Config{})
	fh := &frameHost{stubHost: h}
	m.Host = fh
	m.testAsk = func(string) string { return "" }
	srv, cli := newTestTLSPair(t)
	in, out := newTestMeshLink(srv), newTestMeshLink(cli)
	in.Peer = insB
	in.setClaims(&PeerClaims{Aud: testMesh, Sub: insB, Mbr: "mbr_b", Iat: lp.now - 5, Exp: lp.now + 300, Kid: "k1"})
	m.mu.Lock()
	m.direct[insB] = in
	m.mu.Unlock()
	go m.task("link", func() { m.readLinkLoop(in) }, nil)
	var falls atomic.Int32
	for _, part := range []string{"lists", "peers", "control"} {
		var runs atomic.Int32
		m.startPart(part, func() {
			if runs.Add(1) <= 2 {
				time.Sleep(20 * time.Millisecond)
				falls.Add(1)
				panic("unexpected")
			}
			<-m.ctx.Done()
		}, nil)
	}
	for i := range 300 {
		if !out.SendFrame(map[string]any{"v": 1, "op": "msg", "msg_id": fmt.Sprintf("m-%d", i), "body": "x"}) {
			t.Fatalf("message %d wasn't sent", i)
		}
		if i%3 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	all := func() bool { fh.fmu.Lock(); defer fh.fmu.Unlock(); return len(fh.ids) >= 300 && falls.Load() == 6 }
	if !waitRelayFirst(t, 5*time.Second, all) {
		t.Fatalf("%d of 300 arrived, %d falls", len(fh.ids), falls.Load())
	}
	time.Sleep(50 * time.Millisecond)
	fh.fmu.Lock()
	defer fh.fmu.Unlock()
	for i, id := range fh.ids {
		if id != fmt.Sprintf("m-%d", i) {
			t.Fatalf("message %d is %s", i, id)
		}
	}
	if len(fh.ids) != 300 || !in.Alive() || m.direct[insB] != in {
		t.Fatalf("%d messages, link alive %v", len(fh.ids), in.Alive())
	}
}
