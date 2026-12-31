package proxy

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// resentToRestarted: a message to alice went out, alice's receipt was lost with the link, alice's a4sx restarted with
// the same folder; the second sending is on its way. race: the pair had another live link (a reconnect race).
func resentToRestarted(t *testing.T, mid string, race bool) (*Proxy, *Link) {
	t.Helper()
	p := queueCell(t)
	p.sessions = t.TempDir()
	aid := p.byName["alice"]
	l1, l2 := newLink(p, "p-x", nil, nil), newLink(p, "p-x", nil, nil)
	p.mu.Lock()
	rt := p.routes[aid]
	rt.Origin, rt.Link, p.links["p-x"] = "p-x", l1, l1
	p.mu.Unlock()
	p.sendOut("alice", "hello", mid)
	p.saveSentCopy(mid, "alice", aid, "hello", nowMs()+600_000, 0, false, 0)

	l1.alive.Store(false)
	dropped := map[string]*Route{}
	p.mu.Lock()
	if race {
		p.links["p-x"], rt.Link = l2, l2
	} else {
		delete(p.links, "p-x")
		delete(p.byName, "alice")
		delete(p.routes, aid)
		dropped["alice"] = rt
	}
	p.mu.Unlock()
	p.sweepLink(l1, dropped)
	p.mu.Lock()
	p.links["p-x"], rt.Link, p.byName["alice"], p.routes[aid] = l2, l2, aid, rt
	for _, it := range p.queues["alice"] {
		it.nextTry = 0 // its backoff is over
	}
	p.mu.Unlock()
	return p, l2
}

// The receiver has the first copy but, restarted, no receipt to replay: at the time limit the sender hears "may not
// have arrived", never "not delivered, send it again"; a receipt that comes later still corrects it.
func TestResentMessagePastItsTimeLimitIsLostNeverExpired(t *testing.T) {
	for _, race := range []bool{false, true} {
		t.Run(map[bool]string{false: "link_drop", true: "reconnect_race"}[race], func(t *testing.T) {
			mid := "resent-ttl"
			recv := bareProxy(t)
			recv.dedup.Add(mid)
			recv.dedup.Tick()
			recv.dedup = NewDedup(recv.State) // restarted: the id is known, the receipt is gone
			back := newLink(recv, "p-bob", nil, nil)

			p, l2 := resentToRestarted(t, mid, race)
			go p.drainQueue("alice")
			eventually(t, "the second sending", func() bool { return len(l2.q) > 0 })
			if recv.dedup.Add(mid) {
				t.Fatal("the restarted receiver took the message twice")
			}
			if recv.replayRcptFor(back, mid); len(back.q) != 0 {
				t.Fatal("a receipt came from nowhere")
			}
			p.mu.Lock()
			st, ok := p.dstate.Get(mid)
			if ok {
				st.ttl, st.wait, st.t = 60, 60, mono()-61
			}
			p.mu.Unlock()
			if !ok {
				t.Fatal("the second sending isn't tracked")
			}
			p.sweepDeliveries()
			if got := ended(p); !slices.Equal(got, []string{mid + " lost link_down"}) {
				t.Fatalf("ended as %v", got)
			}
			p.mu.Lock()
			_, corrects := p.swept.Get(mid)
			n := len(p.keptNotices)
			text := ""
			if n > 0 {
				text = p.keptNotices[n-1].text
			}
			p.mu.Unlock()
			if n != 1 || !strings.Contains(text, RcptText("alice", "lost", "")) {
				t.Fatalf("%d notices, the last %q", n, text)
			}
			if !corrects {
				t.Fatal("a later receipt wouldn't correct it")
			}
		})
	}
}

// Refused before hand-over and queued again, or still queued at the stop: a message sent twice is never "not
// delivered" either.
func TestResentMessageThatEndsInTheQueueIsLost(t *testing.T) {
	for _, stop := range []bool{false, true} {
		p := queueCell(t)
		p.sessions = t.TempDir()
		it := &queueItem{mid: "resent-q", resentOnce: true, expMs: nowMs() - 1}
		want := "resent-q lost link_down"
		if stop {
			want = "resent-q lost proxy_stopping"
			p.queues["alice"] = []*queueItem{it}
			p.failQueuedOnStop()
		} else {
			p.queueExpired("alice", it)
		}
		if got := ended(p); !slices.Equal(got, []string{want}) {
			t.Fatalf("stop %v: ended as %v", stop, got)
		}
	}
}

// Without its session nothing goes to a cell that is offline: the stop doesn't wait for it.
func TestStopDoesNotWaitForAnOfflineCellWithoutASession(t *testing.T) {
	p := queueCell(t)
	p.shutdownDrainMax = 2 * time.Second
	p.queues["alice"] = []*queueItem{{mid: "q-no-session", aid: p.byName["alice"], expMs: nowMs() + 600_000}}
	delete(p.routes, p.byName["alice"])
	delete(p.byName, "alice")
	p.sessions = t.TempDir() // the session has ended
	t0 := time.Now()
	p.stayToSend()
	p.drainBeforeStop()
	if d := time.Since(t0); d > 500*time.Millisecond {
		t.Fatalf("waited %v for a queue nothing can leave", d)
	}
	if len(p.queues["alice"]) != 1 {
		t.Fatal("the message is no longer there to be reported")
	}
}

const stopDedupEnv = "A4SX_TEST_STOP_DEDUP_DIR"

// An id taken right before an orderly stop is still known after it; during the drain it is written too.
func TestStopWritesTheTakenIds(t *testing.T) {
	if dir := os.Getenv(stopDedupEnv); dir != "" { // the child: takes a message, stops
		p := bareProxy(t)
		p.dedup = NewDedup(dir)
		p.dedup.Add("taken-before-stop")
		p.Shutdown()
	}
	dir := t.TempDir()
	c := exec.Command(os.Args[0], "-test.run=^TestStopWritesTheTakenIds$")
	c.Env = append(os.Environ(), stopDedupEnv+"="+dir)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("the stop: %v\n%s", err, out)
	}
	if !NewDedup(dir).Has("taken-before-stop") {
		t.Fatal("the id is new again after the stop")
	}
}

func TestDrainWritesTheTakenIds(t *testing.T) {
	p := queueCell(t)
	p.shutdownDrainMax = 120 * time.Millisecond
	p.dstate.Set("m-wait", &dstate{to: "alice", peer: "p-x", state: "sent", caps: true, t: mono()})
	p.dedup.Add("taken-in-drain")
	p.drainBeforeStop()
	b, _ := os.ReadFile(p.dedup.path)
	if !strings.Contains(string(b), "taken-in-drain") {
		t.Fatal("the drain kept the id in memory only")
	}
}
