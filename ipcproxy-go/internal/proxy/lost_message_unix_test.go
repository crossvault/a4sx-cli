//go:build unix

package proxy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// The Go half of tests/test_ipc_proxy_lost_message.py: a message lost although its sender was told "sent".

func nextFrame(l *Link) string {
	select {
	case b := <-l.q:
		return string(b)
	default:
		return ""
	}
}

// One failed read of the session record is not remembered: the file doesn't change afterwards.
func TestOneFailedReadOfTheRecordIsNotRemembered(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every file")
	}
	p := bareProxy(t)
	p.harnessPid = os.Getpid()
	f := filepath.Join(p.sessions, strconv.Itoa(os.Getpid())+".json")
	if err := os.Chmod(f, 0); err != nil {
		t.Fatal(err)
	}
	if p.Harness() != nil {
		t.Fatal("a record that can't be read is no harness")
	}
	if err := os.Chmod(f, 0o600); err != nil {
		t.Fatal(err)
	}
	if p.Harness() == nil {
		t.Fatal("the failed read was remembered: the session stays unseen until its record changes")
	}
}

// lostSetup: bob's proxy, signed off, with alice's live link.
func lostSetup(t *testing.T) (*Proxy, *Link) {
	p, _, l, _ := raceSetup(t, false, 0)
	p.mesh = &mesh.Mode{Host: p, MeshID: "m-test", Ident: &mesh.Identity{Aid: p.Aid}}
	p.flows = NewFlowSource(p, "", nil)
	return p, l
}

func allFrames(l *Link) (out []string) {
	for f := nextFrame(l); f != ""; f = nextFrame(l) {
		out = append(out, f)
	}
	return out
}

func hasOps(t *testing.T, what string, l *Link, ops ...string) []string {
	t.Helper()
	got := allFrames(l)
	ok := len(got) == len(ops)
	for i := 0; ok && i < len(ops); i++ {
		ok = strings.Contains(got[i], `"op": "`+ops[i]+`"`)
	}
	if !ok {
		t.Fatalf("%s: want %v, got %q", what, ops, got)
	}
	return got
}

// The session isn't found for a moment: the cell stays announced. It is signed off after the grace, and at once when
// the session's process has ended.
func TestPresenceIsPatientUnlessTheProcessEnded(t *testing.T) {
	p, l := lostSetup(t)
	p.harnessPid = os.Getpid()
	h := p.Harness()
	if h == nil {
		t.Fatal("no session to start with")
	}
	p.presenceTick(h)
	hasOps(t, "found", l, "announce")
	for i := 0; i < 5; i++ {
		p.presenceTick(nil)
	}
	hasOps(t, "not found for a moment", l)
	if !p.harnessPresent() {
		t.Fatal("signed off after a few looks")
	}
	p.presenceTick(h)
	hasOps(t, "found again", l)
	p.presenceTick(nil)
	p.unseenAt -= PresenceGraceS + 1
	p.presenceTick(nil)
	hasOps(t, "not found for the whole grace", l, "withdraw")

	p.presenceTick(h)
	hasOps(t, "back", l, "announce")
	p.sessionLast = &pinnedHarness{os.Getpid(), "another start"} // that process has ended, its pid is used again
	p.presenceTick(nil)
	hasOps(t, "process ended", l, "withdraw")
}

// The session sends while the cell is signed off: announced first, then sent, once. A queued message isn't sent
// while signed off.
func TestSendingWhileSignedOffSignsOnFirst(t *testing.T) {
	p, l := lostSetup(t)
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if v := p.sendOutMesh("alice", "from the queue", "q-1", nowMs()+60000, true, nowMs(), 1, ""); v != "requeue" {
		t.Fatalf("a queued message while signed off: %q, want requeue", v)
	}
	hasOps(t, "signed off", l)
	if a := p.sendForTool("alice", "hello", "m-1", os.Getpid(), start, true); a != nil {
		t.Fatalf("nothing went wrong, but: %+v", a)
	}
	if got := hasOps(t, "send", l, "announce", "msg"); !strings.Contains(got[1], `"msg_id": "m-1"`) {
		t.Fatalf("not the message: %q", got[1])
	}
	p.presenceTick(nil) // the look still finds nothing
	hasOps(t, "after the send", l)
}

// Two sends at the same moment while signed off: one announcement, before both messages.
func TestTwoSendsAtOnceWhileSignedOff(t *testing.T) {
	p, l := lostSetup(t)
	done := make(chan struct{})
	for _, id := range []string{"m-1", "m-2"} {
		go func() { p.sendForTool("alice", "hello", id, 0, "", true); done <- struct{}{} }()
	}
	<-done
	<-done
	hasOps(t, "both", l, "announce", "msg", "msg")
}

// Not sent because the cell is signed off: the person's words say queued, never sent, and the message stays.
func TestNotSentWhileSignedOffIsQueuedAndSaysSo(t *testing.T) {
	p, l := lostSetup(t)
	a := &sendAnswer{}
	p.sendAnswers = map[string]*sendAnswer{"m-1": a}
	p.sendOut("alice", "hello", "m-1") // signed off, and nothing shows that the session runs
	hasOps(t, "signed off", l)
	if len(p.queues["alice"]) != 1 || a.failed || !strings.Contains(a.text, "can't find this cell's session") {
		t.Fatalf("queue %d, answer %+v", len(p.queues["alice"]), a)
	}
}

// The mode file only says whether a message may be handed over. Whatever happens to it, the cell of a running session
// stays; and a file of another session never opens the inbox.
func TestTheModeFileNeverSignsTheCellOff(t *testing.T) {
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	mode := filepath.Join(f.dir, "modes", "s1.json")
	f.p.presenceTick(f.p.Harness())
	if !f.p.harnessPresent() {
		t.Fatal("not there to start with")
	}
	for name, body := range map[string]string{
		"deleted": "-", "empty": "", "broken": "{", "a list": "[]",
		"another session's": `{"v": 1, "perm_mode": "bypassPermissions", "session_id": "s2"}`,
		"plan":              `{"v": 1, "perm_mode": "plan", "session_id": "s1"}`,
	} {
		_ = os.Remove(mode)
		if body != "-" {
			if err := os.WriteFile(mode, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		h := f.p.Harness()
		if h != nil {
			t.Errorf("%s: a message would be handed over: %v", name, h)
		}
		f.p.presenceTick(h)
		f.p.unseenAt -= 10 * PresenceGraceS
		f.p.presenceTick(h)
		if !f.p.harnessPresent() {
			t.Fatalf("%s: signed off", name)
		}
	}
	writeJSON(t, mode, map[string]any{"v": 1, "perm_mode": "default", "session_id": "s1"})
	if h := f.p.Harness(); h["permClass"] != "prompting" {
		t.Fatalf("known again: %v", h)
	}
	f.bound(t, boundOpts{noRecord: true}) // also without Claude Code's own record, or anybody who watches
	for range 3 {
		f.p.presenceTick(f.p.Harness())
		f.p.unseenAt -= 10 * PresenceGraceS
	}
	if !f.p.harnessPresent() {
		t.Fatal("signed off although its process runs on and is bound to this cell")
	}
	writeJSON(t, filepath.Join(f.dir, "sessions.json"), map[string]any{"v": 1, "seq": 9, "regs": []any{}}) // unknown
	f.p.attachPipeForget()
	f.p.presenceTick(f.p.Harness())
	if !f.p.harnessPresent() {
		t.Fatal("signed off at the first look that found nothing")
	}
	f.p.unseenAt -= 10 * PresenceGraceS
	f.p.presenceTick(f.p.Harness())
	if f.p.harnessPresent() {
		t.Fatal("still there without a record after the grace")
	}
}

// The mesh tool hears a refusal in the answer to its send, when it asks for that; an older one gets the plain answer.
func TestTheToolHearsARefusalInItsAnswer(t *testing.T) {
	p, l := lostSetup(t)
	big := strings.Repeat("x", 2<<20)
	if a := p.sendForTool("alice", big, "m-1", 0, "", true); a == nil || !a.failed || !strings.HasPrefix(a.text, NoticePrefix+"not sent to «alice»: ") {
		t.Fatalf("answer %+v", a)
	}
	if len(p.sendAnswers) != 0 {
		t.Fatal("the answer is kept after the send")
	}
	if a := p.sendForTool("alice", big, "m-2", 0, "", false); a != nil {
		t.Fatalf("answer %+v", a)
	}
	p.tellPresence(l) // wait for background sessionProven write below t.TempDir()
}

// own: what the session's own SendMessage writes to a mirror, from this process.
func own(p *Proxy, body string) {
	fr := pyjson.Obj{{K: "type", V: "user"}, {K: "msg_id", V: "native-0001"}, {K: "message", V: pyjson.Obj{{K: "role", V: "user"},
		{K: "content", V: "<cross-session-message from=\"uds:/x\" from-name=\"n\" from-mode=\"prompting\">\n" + body +
			"\n</cross-session-message>"}}}}
	p.fromHarness("alice", nil, os.Getpid(), pyjson.Dumps(fr))
}

// The session's own SendMessage while its record can't be found: taken from the process last seen, also when the cell was
// signed off meanwhile; not when that pid is another process now.
func TestTheSessionsOwnSendWithoutItsRecord(t *testing.T) {
	for _, ended := range []bool{false, true} {
		p, l := lostSetup(t)
		p.presenceTick(p.Harness())
		if err := os.RemoveAll(p.sessions); err != nil {
			t.Fatal(err)
		}
		p.presenceTick(p.Harness())
		p.unseenAt -= PresenceGraceS + 1
		p.presenceTick(p.Harness())
		hasOps(t, "signed off after a while", l, "announce", "withdraw")
		if ended {
			p.sessionLast.start = "another start" // the pid is used again
		}
		own(p, "hello")
		if ended {
			hasOps(t, "another process", l)
			continue
		}
		if got := hasOps(t, "own send", l, "announce", "msg"); !strings.Contains(got[1], "hello") {
			t.Fatalf("not the message: %q", got[1])
		}
	}
}

// claude-attach: the process last seen speaks for this cell only while its session is bound to it. Detached, moved to
// another cell or displaced by another session: refused, the cell is signed off and stays so. A binding that can't be read
// allows no send either, but doesn't sign off at the first look.
func TestAnotherCellsSessionNeverSendsAsThisOne(t *testing.T) {
	host := func(sid string, pid int, start string, seq int) map[string]any {
		return map[string]any{"host_pid": pid, "proc_start": start, "session_id": sid, "seq": seq}
	}
	for name, c := range map[string]struct {
		do          func(f *attachFixture, start string)
		sends, stay bool
	}{
		"bound": {func(*attachFixture, string) {}, true, true},
		"detached": {func(f *attachFixture, _ string) {
			writeJSON(t, filepath.Join(f.dir, "bindings.json"), map[string]any{"v": 1, "sessions": map[string]any{}})
		}, false, false},
		"moved to another cell": {func(f *attachFixture, _ string) { bindTo(t, f.dir, "s1", "ins_another", 3) }, false, false},
		"displaced": {func(f *attachFixture, start string) {
			writeJSON(t, filepath.Join(f.dir, "sessions.json"), map[string]any{"v": 1, "seq": 3, "regs": []any{
				host("s1", os.Getpid(), start, 1), host("s2", os.Getppid(), "1", 3)}})
			bindTo(t, f.dir, "s2", attachTestIID, 4)
		}, false, false},
		"the binding can't be read": {func(f *attachFixture, _ string) {
			_ = os.WriteFile(filepath.Join(f.dir, "bindings.json"), []byte("{"), 0o600)
		}, false, true},
		"the process has no entry": {func(f *attachFixture, _ string) {
			writeJSON(t, filepath.Join(f.dir, "sessions.json"), map[string]any{"v": 1, "seq": 3, "regs": []any{}})
		}, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAttachFixture(t)
			p, l := lostSetup(t)
			p.conf, p.attachEP = f.p.conf, f.p.attachEP
			start, err := pf.ProcStart(os.Getpid())
			if err != nil {
				t.Fatal(err)
			}
			p.sessionProven(os.Getpid(), start)
			p.tellPresence(l) // (told in the background)
			hasOps(t, "there", l, "announce")
			c.do(f, start)
			p.presenceTick(nil)
			if p.harnessPresent() != c.stay {
				t.Errorf("there: %v, want %v", p.harnessPresent(), c.stay)
			}
			p.unseenAt -= PresenceGraceS + 1
			p.presenceTick(nil)
			if c.sends { // bound, and its process runs: it stays, however long nobody watches
				hasOps(t, "still there", l)
				own(p, "hello")
				hasOps(t, "own send", l, "msg")
			} else {
				hasOps(t, "signed off", l, "withdraw")
				own(p, "hello")
				hasOps(t, "own send", l)
			}
		})
	}
}

// Nothing is taken from the queue while the cell is signed off.
func TestNothingIsDrainedWhileSignedOff(t *testing.T) {
	p, l := lostSetup(t)
	p.sendOut("alice", "hello", "m-1")
	for range 3 {
		p.queueTick()
	}
	time.Sleep(200 * time.Millisecond)
	hasOps(t, "signed off", l)
	if len(p.queues["alice"]) != 1 || p.queues["alice"][0].tries != 0 {
		t.Fatalf("the queue was touched: %+v", p.queues["alice"])
	}
}

// A link that takes its time holds up only itself: the state changes and a send to another cell goes out meanwhile. Two
// quick changes reach a link in their order, or as the last one only.
func TestASlowLinkHoldsUpOnlyItself(t *testing.T) {
	p, l := lostSetup(t)
	slow := newLink(p, "p-slow", nil, &RegEntry{ProxyID: "p-slow"})
	p.links["p-slow"] = slow
	slow.annMu.Lock() // as while an announcement is still being written there
	done := make(chan struct{})
	go func() {
		p.sendForTool("alice", "hello", "m-1", 0, "", true)
		p.presenceStep(nil, nil)
		p.sessionLast = &pinnedHarness{os.Getpid(), "another start"}
		p.presenceStep(nil, nil) // ended
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a slow link held up a send or a change")
	}
	// (the announcement in the background may already have told the change after the message)
	got := allFrames(l)
	if len(got) < 2 || !strings.Contains(got[0], `"op": "announce"`) || !strings.Contains(got[1], `"op": "msg"`) {
		t.Fatalf("the other link: %q", got)
	}
	if p.harnessPresent() {
		t.Fatal("still there")
	}
	slow.annMu.Unlock()
	p.tellPresence(slow)
	p.tellPresence(l)
	if got = append(got, allFrames(l)...); len(got) != 3 || !strings.Contains(got[2], `"op": "withdraw"`) {
		t.Fatalf("the other link: %q", got)
	}
	got = allFrames(slow)
	if len(got) == 0 || !strings.Contains(got[len(got)-1], `"op": "withdraw"`) {
		t.Fatalf("the slow link heard last: %q", got)
	}
	p.announce(slow, "announce") // the regular repeat, which looked before the change
	hasOps(t, "after the withdraw", slow)
}

// A look that began before a send never brings the old session back.
func TestAStaleLookKeepsTheNewerSession(t *testing.T) {
	p, l := lostSetup(t)
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	old := &pinnedHarness{4242, "1"}
	p.sessionLast = old
	p.sessionProven(os.Getpid(), start) // while the look goes on
	p.tellPresence(l)                   // (told in the background, which writes below the test's folder)
	p.presenceStep(old, old)
	if p.sessionLast == nil || p.sessionLast.pid != os.Getpid() {
		t.Fatalf("the old session is back: %+v", p.sessionLast)
	}
	if p.presenceStep(nil, p.sessionLast); !p.harnessPresent() {
		t.Fatal("signed off")
	}
}

// An announcement that failed is made again; a send meanwhile isn't sent, and its sender hears it.
func TestAFailedAnnouncementIsMadeAgain(t *testing.T) {
	p, l := lostSetup(t)
	state := p.State
	fail := func() { p.State, p.seqHi, p.seqNext = filepath.Join(state, "gone"), 0, 1 }
	p.presenceMu.Lock()
	p.setPresent(true)
	p.presenceMu.Unlock()
	for range 3 {
		fail()
		if p.tellPresence(l) {
			t.Fatal("told")
		}
	}
	hasOps(t, "failed", l)
	p.State, p.seqHi, p.seqNext = state, 0, 1
	p.sessionProven(os.Getpid(), "")
	p.presenceTick(map[string]any{"pid": float64(os.Getpid())})
	p.presenceTick(map[string]any{"pid": float64(os.Getpid())})
	hasOps(t, "again", l, "announce")
	p.presenceMu.Lock()
	p.setPresent(false)
	p.setPresent(true)
	p.presenceMu.Unlock()
	p.sendOut("alice", "hello", "m-2") // announced by the send itself, before its message
	hasOps(t, "a send", l, "announce", "msg")
	fail()
	p.seqHi = 1 // one number is left, for the message itself
	p.presenceMu.Lock()
	p.setPresent(true)
	p.presenceMu.Unlock()
	p.sendOut("alice", "hello", "m-3")
	hasOps(t, "a send that can't be announced", l)
}

// An announcement the link didn't take (Send says false, no panic) counts as failed: told again, said once. In this
// build that is also the end of the link, and the next one is told by itself.
func TestARefusedAnnouncementIsMadeAgain(t *testing.T) {
	for _, op := range []string{"announce", "withdraw"} {
		p, l := lostSetup(t)
		p.presenceMu.Lock()
		p.setPresent(op == "announce")
		p.presenceMu.Unlock()
		for len(l.q) < cap(l.q) { // full
			l.q <- []byte("x\n")
		}
		if p.tellPresence(l) || !l.annFailed.Load() || !l.annDue.Load() {
			t.Fatalf("%s: a refused announcement counts as told", op)
		}
		if l.Alive() {
			t.Fatalf("%s: the link that lost a frame goes on", op)
		}
		if p.announce(l, op) || p.tellPresence(l) {
			t.Fatalf("%s: a link that has ended took it", op)
		}
		allFrames(l)
		l.alive.Store(true)
		var h map[string]any
		if op == "announce" {
			h = map[string]any{"pid": float64(os.Getpid())}
		}
		p.presenceTick(h)
		p.presenceTick(h)
		hasOps(t, "again", l, op)
	}
}

// A session that ended but was never reaped (a container without an init) is gone: signed off at once.
func TestASessionNobodyReapedSignsOff(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the process state is read from /proc")
	}
	p, l := lostSetup(t)
	c := exec.Command("cat")
	in, err := c.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Wait() }()
	pid := c.Process.Pid
	start, err := pf.ProcStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := json.Marshal(map[string]any{"pid": pid, "procStart": start, "name": "bob", "cwd": p.State,
		"messagingSocketPath": "/x"})
	if err := os.WriteFile(filepath.Join(p.sessions, strconv.Itoa(pid)+".json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	p.harnessPid = pid
	p.presenceTick(p.Harness())
	hasOps(t, "there", l, "announce")
	_ = in.Close() // it ends; nobody waits for it yet
	eventually(t, "ended", func() bool {
		b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		return err == nil && strings.Contains(string(b), ") Z ")
	})
	if p.Harness() != nil {
		t.Fatal("still a session to hand messages to")
	}
	p.presenceTick(p.Harness())
	hasOps(t, "ended, not reaped", l, "withdraw")
}

// A message from the queue whose announcement failed stays in its place and goes out later.
func TestAQueuedMessageOutlivesAFailedAnnouncement(t *testing.T) {
	p, c := pacedCell(t)
	d := connect(t, p, takesAll)
	mids := backlog(t, p, 0, 2)
	p.presenceMu.Lock()
	p.setPresent(true)
	p.presenceMu.Unlock()
	state := p.State
	p.State, p.seqHi, p.seqNext = filepath.Join(state, "gone"), 1, 1 // one number is left, for the message itself
	p.drainQueue("alice")
	p.State, p.seqHi, p.seqNext = state, 0, 1
	if q := queued(p); !slices.Equal(q, mids) || len(ended(p)) != 0 || len(d.came()) != 0 {
		t.Fatalf("queued %q, ended %q, came %q", q, ended(p), d.came())
	}
	for range 5 {
		c.step(DeliveryRetryMaxS)
		tick(t, p)
	}
	if got := d.taken(); !slices.Equal(got, mids) {
		t.Fatalf("taken %q", got)
	}
}

func TestQuickChangesReachALinkInOrder(t *testing.T) {
	p, l := lostSetup(t)
	for i := range 200 {
		p.sessionProven(0, "") // there, told in the background
		p.sessionLast = &pinnedHarness{os.Getpid(), "another start"}
		p.presenceTick(nil) // ended
		if i%2 == 0 {
			p.sessionLast = nil
			p.sessionProven(0, "")
		}
		p.tellPresence(l)
		got := allFrames(l)
		want := `"op": "withdraw"`
		if i%2 == 0 {
			want = `"op": "announce"`
		}
		if len(got) == 0 || !strings.Contains(got[len(got)-1], want) {
			t.Fatalf("change %d: the peer heard last %q, want %s", i, got, want)
		}
	}
}
