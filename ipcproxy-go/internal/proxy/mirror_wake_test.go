//go:build !windows

package proxy

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// #3123 in Go (#3036 C10): a delivery waiting on a mirror is woken at once when the mirror goes down or is removed.
// After a hand-over a message gives up as uncertain and is never written a second time; a control notice falls back
// to the proxy's own delivery; nothing handed over is delivered by the proxy itself.

// wakeInbox is a real Claude Code inbox socket that keeps every line written to it.
type wakeInbox struct {
	path  string
	mu    sync.Mutex
	lines []string
}

func (in *wakeInbox) count() int {
	in.mu.Lock()
	defer in.mu.Unlock()
	return len(in.lines)
}

// wakeProxy is a Proxy whose harness record (this test process) names a real inbox socket.
func wakeProxy(t *testing.T) (*Proxy, *wakeInbox) {
	t.Helper()
	dir, err := os.MkdirTemp("", "wk-") // testiso's root, a short path: unix socket paths stay under 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sess := filepath.Join(dir, "sessions")
	if err := os.Mkdir(sess, 0o700); err != nil {
		t.Fatal(err)
	}
	in := &wakeInbox{path: filepath.Join(dir, "in.sock")}
	ln, err := net.Listen("unix", in.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			in.mu.Lock()
			in.lines = append(in.lines, line)
			in.mu.Unlock()
			_, _ = c.Write([]byte("{}\n"))
			c.Close()
		}
	}()
	me := os.Getpid()
	st, err := pf.ProcStart(me)
	if err != nil {
		t.Skip("no process start time here:", err)
	}
	rec, _ := json.Marshal(map[string]any{"pid": me, "procStart": st, "cwd": dir, "messagingSocketPath": in.path,
		"name": "bob"})
	if err := os.WriteFile(filepath.Join(sess, strconv.Itoa(me)+".json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	p := &Proxy{ID: "p-test", State: dir, sessions: sess, harnessPid: me, conf: map[string]any{},
		recCache: map[string]recCached{}, mirrors: map[string]*Mirror{}, mdeliv: map[int64]*mdeliv{}}
	return p, in
}

// fakeMirror is a mirror whose process is this test: it reads each deliver request from its control channel and
// does what `act` says with it; once its control channel closes (stop), its output closes, so the proxy's real
// mirrorReader sees EOF, as with a mirror process that exits.
func fakeMirror(t *testing.T, p *Proxy, name string, act func(req map[string]any, out *os.File)) *Mirror {
	t.Helper()
	ctlR, ctlW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("true")
	if err := cmd.Start(); err != nil {
		t.Skip("no `true` to stand in for the mirror process:", err)
	}
	m := &Mirror{cmd: cmd, ctl: ctlW, out: outR, Sock: "/mirror/" + name, Pid: cmd.Process.Pid, Deliver: true,
		dead: make(chan struct{})}
	p.mu.Lock()
	p.mirrors[name] = m
	p.mu.Unlock()
	go func() {
		br := bufio.NewReader(ctlR)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				break
			}
			var req map[string]any
			if json.Unmarshal([]byte(line), &req) == nil {
				act(req, outW)
			}
		}
		_ = outW.Close()
		_ = ctlR.Close()
	}()
	go p.mirrorReader(name, m, bufio.NewReader(outR))
	return m
}

// writeLine is the mirror's deliver: the request's line into the inbox (inbox_send).
func writeLine(t *testing.T, req map[string]any) {
	path, _ := req["path"].(string)
	line, _ := req["line"].(string)
	if err := directSend(path, []byte(line+"\n"), nil); err != nil {
		t.Errorf("the fake mirror could not write: %v", err)
	}
}

func deliverAsync(p *Proxy, sock string, o deliverOpts) chan bool {
	res := make(chan bool, 1)
	go func() { res <- p.Deliver("alice", sock, "prompting", "hello", "m-1", o) }()
	return res
}

func waitResult(t *testing.T, res chan bool, within time.Duration) bool {
	t.Helper()
	select {
	case ok := <-res:
		return ok
	case <-time.After(within):
		t.Fatalf("the delivery still waits after %v (a removed mirror must wake it at once)", within)
	}
	return false
}

func logHas(p *Proxy, s string) bool {
	b, _ := os.ReadFile(filepath.Join(p.State, "proxy.log"))
	return strings.Contains(string(b), s)
}

// The reviewer's probe (#3123 B1) as a test: the mirror has written the message and the mirror is removed before
// its answer comes. One copy, false, uncertain, drop harness_unreachable:mirror_down, at once.
func TestMirrorRemovedAfterItWroteGivesUncertainAndOneCopy(t *testing.T) {
	p, in := wakeProxy(t)
	written := make(chan struct{})
	m := fakeMirror(t, p, "bob", func(req map[string]any, _ *os.File) {
		writeLine(t, req)
		close(written) // and no answer: Claude Code hasn't closed its connection yet
	})
	info := &deliverInfo{}
	res := deliverAsync(p, m.Sock, deliverOpts{info: info})
	<-written
	start := time.Now()
	p.dropMirror("bob")
	if waitResult(t, res, 5*time.Second) {
		t.Fatal("a woken message wait must be false")
	}
	if time.Since(start) > 4*time.Second || !info.Uncertain {
		t.Fatalf("after %v uncertain=%v", time.Since(start), info.Uncertain)
	}
	time.Sleep(300 * time.Millisecond)
	if n := in.count(); n != 1 {
		t.Fatalf("%d copies in the inbox, want exactly 1", n)
	}
	if !logHas(p, `"reason": "harness_unreachable:mirror_down"`) {
		t.Fatal("no drop harness_unreachable:mirror_down")
	}
}

// The mirror process dies (its reader sees EOF) after writing: the same, from the reader's wake.
func TestMirrorExitAfterItWroteGivesUncertainAndOneCopy(t *testing.T) {
	p, in := wakeProxy(t)
	m := fakeMirror(t, p, "bob", func(req map[string]any, _ *os.File) {
		writeLine(t, req)
	})
	info := &deliverInfo{}
	res := deliverAsync(p, m.Sock, deliverOpts{info: info})
	if !waitFor(func() bool { return in.count() == 1 }) {
		t.Fatal("the mirror never wrote")
	}
	m.stop() // the control channel closes: the fake exits, its output closes, the reader wakes the wait
	if waitResult(t, res, 5*time.Second) || !info.Uncertain {
		t.Fatalf("a message whose mirror died after the hand-over: uncertain=%v", info.Uncertain)
	}
	time.Sleep(300 * time.Millisecond)
	if n := in.count(); n != 1 {
		t.Fatalf("%d copies in the inbox, want exactly 1", n)
	}
}

// A control notice handed to a mirror that goes away falls back to the proxy's own delivery: a second copy of a
// notice is harmless, a lost one is not.
func TestControlNoticeFallsBackWhenItsMirrorGoes(t *testing.T) {
	p, in := wakeProxy(t)
	written := make(chan struct{})
	m := fakeMirror(t, p, "bob", func(req map[string]any, _ *os.File) {
		writeLine(t, req)
		close(written)
	})
	ctl := pyjson.Obj{{"type", "notice"}, {"code", "link_down"}}
	res := deliverAsync(p, m.Sock, deliverOpts{ctl: ctl})
	<-written
	p.dropMirror("bob")
	if !waitResult(t, res, 5*time.Second) {
		t.Fatal("the notice must be delivered by the proxy itself")
	}
	if n := in.count(); n != 2 || !logHas(p, `"error": "mirror_down"`) {
		t.Fatalf("%d copies (want the mirror's and the fallback)", n)
	}
}

// A mirror already gone is never handed anything: the proxy delivers itself, one copy.
func TestGoneMirrorIsNeverHandedAnything(t *testing.T) {
	p, in := wakeProxy(t)
	handed := make(chan struct{}, 1)
	m := fakeMirror(t, p, "bob", func(map[string]any, *os.File) { handed <- struct{}{} })
	p.mirrorGone(m)
	if !waitResult(t, deliverAsync(p, m.Sock, deliverOpts{}), 5*time.Second) || in.count() != 1 {
		t.Fatalf("not delivered by the proxy itself: %d copies", in.count())
	}
	select {
	case <-handed:
		t.Fatal("handed to a gone mirror")
	default:
	}
}

// An answer recorded before the mirror went still counts (#3123 N1): ok, never thrown away for a fallback.
func TestAnAnswerThatCameBeforeTheMirrorWentIsKept(t *testing.T) {
	p, in := wakeProxy(t)
	var m *Mirror
	m = fakeMirror(t, p, "bob", func(req map[string]any, _ *os.File) {
		writeLine(t, req)
		rid, _ := req["rid"].(float64)
		p.mirrorDelivered(map[string]any{"rid": int64(rid), "ok": true})
		p.mirrorGone(m)
	})
	if !waitResult(t, deliverAsync(p, m.Sock, deliverOpts{}), 5*time.Second) {
		t.Fatal("an ok in hand was thrown away")
	}
	time.Sleep(200 * time.Millisecond)
	if n := in.count(); n != 1 {
		t.Fatalf("%d copies, want 1", n)
	}
}

func waitFor(fn func() bool) bool {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if fn() {
			return true
		}
	}
	return false
}

// #3123 review D1 through the real path: a link-down notice (meshLinkNotice -> meshLocalNotice -> Deliver, no
// control frame) handed to bob's mirror, which writes it, and then bob's mirror is removed: the proxy writes it
// itself as well (two copies; a lost notice is the worse outcome), and the notice counts as said.
func TestLinkDownNoticeFallsBackWhenItsMirrorGoes(t *testing.T) {
	p, in := wakeProxy(t)
	p.harnessOn.Store(true)
	p.meshNotice = map[string]float64{}
	p.routes = map[string]*Route{}
	p.links = map[string]*Link{}
	if MeshNotices["gate_refused"] == "" {
		t.Fatal("no generated link-down text for gate_refused")
	}
	written := make(chan struct{})
	fakeMirror(t, p, "bob", func(req map[string]any, _ *os.File) {
		writeLine(t, req)
		close(written)
	})
	l := &Link{Peer: "ins_" + strings.Repeat("b", 32), Mesh: true, Entry: &RegEntry{Name: "bob"}}
	done := make(chan struct{})
	go func() { p.meshLinkNotice(l, "gate_refused", false); close(done) }()
	<-written
	p.dropMirror("bob")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the link-down notice still waits on a removed mirror")
	}
	if n := in.count(); n != 2 || !logHas(p, `"error": "mirror_down"`) || !logHas(p, `"ev": "mesh_notice"`) {
		t.Fatalf("%d copies of the link-down notice (want the mirror's and the proxy's own)", n)
	}
	in.mu.Lock()
	second := in.lines[1]
	in.mu.Unlock()
	if !strings.Contains(second, "«bob» (bbbbbbbb): ") && !strings.Contains(second, "\\u00abbob\\u00bb (bbbbbbbb): ") {
		t.Fatalf("not the link-down notice: %q", second)
	}
	p.mu.Lock()
	_, said := p.meshNotice[l.Peer+":gate_refused"]
	p.mu.Unlock()
	if !said {
		t.Fatal("a delivered notice must count as said")
	}
}

// A mesh notice that could not be delivered is not "said": the next one is tried (not muted for
// MeshNoticeDedupS); one that was delivered stays said.
func TestUndeliveredMeshNoticeIsNotMarkedSaid(t *testing.T) {
	p, in := wakeProxy(t)
	p.harnessOn.Store(true)
	p.meshNotice = map[string]float64{}
	p.meshLocalNotice("k", "x", "", ProxyNoticeLabel, false) // no note socket: nowhere to deliver
	p.mu.Lock()
	_, said := p.meshNotice["k"]
	p.mu.Unlock()
	if said {
		t.Fatal("an undelivered notice was marked as said")
	}
	p.noteSock = "/note/sock"
	p.meshLocalNotice("k", "x", "", ProxyNoticeLabel, false)
	p.meshLocalNotice("k", "x", "", ProxyNoticeLabel, false)
	if n := in.count(); n != 1 {
		t.Fatalf("%d copies: the first delivered notice must mute the second", n)
	}
}

// #3123 review N1: a mesh notice that may be in the session (the mirror answered "not ok" after it had sent the line:
// uncertain) stays said; one that surely is not (not ok, nothing sent) is unmuted.
func TestUncertainMeshNoticeStaysSaid(t *testing.T) {
	for _, c := range []struct {
		sent bool
		said bool
	}{{true, true}, {false, false}} {
		p, _ := wakeProxy(t)
		p.harnessOn.Store(true)
		p.meshNotice = map[string]float64{}
		m := fakeMirror(t, p, "bob", func(req map[string]any, _ *os.File) {
			rid, _ := req["rid"].(float64)
			p.mirrorDelivered(map[string]any{"rid": int64(rid), "ok": false, "sent": c.sent, "err": "BrokenPipeError"})
		})
		p.meshLocalNotice("k", "x", m.Sock, "bob (proxy notice)", false)
		p.mu.Lock()
		_, said := p.meshNotice["k"]
		p.mu.Unlock()
		if said != c.said {
			t.Fatalf("sent=%v: said=%v, want %v", c.sent, said, c.said)
		}
	}
}
