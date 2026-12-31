package proxy

// Pipe-first delivery and D-B for claude-attach (#3303, §41.I.2.5), the cases of tests/test_cc_attach_pipe_delivery.py
// ported. As there, the OS pipe is stood in for: attachPipeOn is forced on and attachPipeSend is a fake that applies
// ccpipe.Send's order (the server check, the key, the auth line, the frame), so the same cases run on every OS. The
// real ccpipe.Send runs against a real named pipe in ccpipe's own Windows tests.

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccpipe"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const pipeTestToken = "cccccccccccccccccccccccccccccccc" // made up for the test

type fakePipe struct {
	mu        sync.Mutex
	serverPid int
	lines     []map[string]any
	fail      string // "": none; "open": nothing went out; "handed": the frame had started going out
}

func (fp *fakePipe) send(path string, pid int, token func() string, needToken bool, line []byte) error {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	if fp.fail == "open" {
		return &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
	}
	if fp.serverPid != pid {
		return &ccpipe.ErrServer{Why: "pipe_not_harness"}
	}
	tok := token()
	if tok == "" && needToken {
		return ccpipe.ErrNoKey
	}
	if tok != "" {
		m, _ := pyjson.LoadsObject(ccpipe.AuthLine(tok))
		fp.lines = append(fp.lines, m)
	}
	if fp.fail == "handed" {
		return &ccpipe.Handed{Err: io.ErrClosedPipe}
	}
	m, _ := pyjson.LoadsObject(line)
	fp.lines = append(fp.lines, m)
	return nil
}

func (fp *fakePipe) written() []map[string]any {
	fp.mu.Lock()
	defer fp.mu.Unlock()
	return append([]map[string]any(nil), fp.lines...)
}

type pipeFixture struct {
	*attachFixture
	cfg, sess, work, managed, pipe, start string
	fp                                    *fakePipe
}

// newPipeFixture: the attach proxy as on Windows; the session's Claude config dir is NOT the proxy's
// CLAUDE_CONFIG_DIR (S1: the reg names the session's own).
func newPipeFixture(t *testing.T) *pipeFixture {
	f := newAttachFixture(t)
	f.p.recCache = map[string]recCached{}
	root := t.TempDir()
	pf_ := &pipeFixture{attachFixture: f, cfg: filepath.Join(root, "claude-of-the-session"),
		work: filepath.Join(root, "work"), managed: filepath.Join(root, "managed"),
		pipe: `\\.\pipe\LOCAL\cc-msg-0123456789abcdef0123456789abcdef`, fp: &fakePipe{serverPid: os.Getpid()}}
	pf_.sess = filepath.Join(pf_.cfg, "sessions")
	for _, d := range []string{pf_.sess, pf_.work, pf_.managed, filepath.Join(f.dir, "modes")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pf_.start, _ = pf.ProcStart(os.Getpid())
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(root, "claude-of-the-proxy"))
	t.Setenv(AttachPipeEnv, "")
	oldOn, oldSend, oldMan, oldCache := attachPipeOn, attachPipeSend, attachManagedSettings, attachPipeCacheS
	attachPipeOn = func() bool { return true }
	attachPipeSend = pf_.fp.send
	attachManagedSettings = func() []string { return []string{filepath.Join(pf_.managed, "managed-settings.json")} }
	attachPipeCacheS = 0
	t.Cleanup(func() {
		attachPipeOn, attachPipeSend, attachManagedSettings, attachPipeCacheS = oldOn, oldSend, oldMan, oldCache
	})
	return pf_
}

type boundOpts struct {
	perm          string // "" : no mode file
	noCfg, noKey  bool
	noRecord      bool
	keyNoStart    bool
	pid           int
	start         string
	recordChanges map[string]any
}

// bound: a reg (with the session's config dir and folder), its binding, the mode file, Claude Code's own session
// record and its inbox key.
func (f *pipeFixture) bound(t *testing.T, o boundOpts) {
	t.Helper()
	pid, start := o.pid, o.start
	if pid == 0 {
		pid, start = os.Getpid(), f.start
	}
	reg := map[string]any{"host_pid": pid, "proc_start": start, "session_id": "s1", "seq": 1, "cwd": f.work}
	if !o.noCfg {
		reg["cc_config"] = f.cfg
	}
	writeJSON(t, filepath.Join(f.dir, "sessions.json"), map[string]any{"v": 1, "seq": 1, "regs": []any{reg}})
	bindTo(t, f.dir, "s1", attachTestIID, 2)
	mode := filepath.Join(f.dir, "modes", "s1.json")
	if o.perm != "" {
		writeJSON(t, mode, map[string]any{"v": 1, "perm_mode": o.perm})
	} else {
		_ = os.Remove(mode)
	}
	recPath := filepath.Join(f.sess, strconv.Itoa(pid)+".json")
	if !o.noRecord {
		r := map[string]any{"pid": pid, "sessionId": "s1", "cwd": f.work, "procStart": start, "kind": "interactive",
			"entrypoint": "claude-desktop", "messagingSocketPath": f.pipe, "peerProtocol": 1}
		for k, v := range o.recordChanges {
			if v == nil {
				delete(r, k)
			} else {
				r[k] = v
			}
		}
		writeJSON(t, recPath, r)
	} else {
		_ = os.Remove(recPath)
	}
	key := filepath.Join(f.sess, strconv.Itoa(pid)+"."+ccpipe.KeyHash(f.pipe)+".key")
	_ = os.Remove(key)
	if !o.noKey {
		k := map[string]any{"peerToken": pipeTestToken, "procStart": start}
		if o.keyNoStart {
			delete(k, "procStart")
		}
		writeJSON(t, key, k)
	}
	f.p.attachPipeForget()
}

func (f *pipeFixture) settings(t *testing.T, value any, where string) {
	t.Helper()
	p := map[string]string{"project": filepath.Join(f.work, ".claude", "settings.json"),
		"local": filepath.Join(f.work, ".claude", "settings.local.json"), "user": filepath.Join(f.cfg, "settings.json"),
		"managed": filepath.Join(f.managed, "managed-settings.json"),
		"dropin":  filepath.Join(f.managed, "managed-settings.d", "10-a.json")}[where]
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSON(t, p, map[string]any{"crossSessionInbound": value})
}

// pipeLogHas: proxy.log has an event `ev` whose fields include every kv pair.
func pipeLogHas(t *testing.T, p *Proxy, ev string, kv ...any) bool {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(p.State, "proxy.log"))
	for _, l := range strings.Split(string(b), "\n") {
		m, ok := pyjson.LoadsObject([]byte(l))
		if !ok || m["ev"] != ev {
			continue
		}
		all := true
		for i := 0; i+1 < len(kv); i += 2 {
			got, _ := json.Marshal(m[kv[i].(string)])
			want, _ := json.Marshal(kv[i+1])
			if string(got) != string(want) {
				all = false
			}
		}
		if all {
			return true
		}
	}
	return false
}

// noPeerLine: the watch got no peer message within a short wait.
func noPeerLine(t *testing.T, c net.Conn, br *bufio.Reader) bool {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return true
		}
		if strings.Contains(l, "a4sx.peer_message") {
			return false
		}
	}
}

func peerLine(t *testing.T, c net.Conn, br *bufio.Reader) map[string]any {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("no peer line: %v", err)
		}
		m, _ := pyjson.LoadsObject([]byte(l))
		if m["type"] == "a4sx.peer_message" {
			return m
		}
	}
}

func TestAttachPipeBoundSessionIsTheHarnessWithoutAWatcher(t *testing.T) {
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	h := f.p.Harness()
	if h == nil || h["messagingSocketPath"] != f.pipe || h["ccSessions"] != f.sess || h["permClass"] != "prompting" {
		t.Fatalf("harness: %v", h)
	}
	// S1: a reg from an older CLI (no cc_config) falls back to the proxy's CLAUDE_CONFIG_DIR: no record there
	f.bound(t, boundOpts{perm: "default", noCfg: true})
	if h := f.p.Harness(); h != nil {
		t.Fatalf("an older reg found the session's own config dir: %v", h)
	}
}

func TestAttachPipeConditionsFallBackToTheWatcher(t *testing.T) {
	f := newPipeFixture(t)
	for name, o := range map[string]boundOpts{
		"protocol null":   {perm: "default", recordChanges: map[string]any{"peerProtocol": nil}},
		"protocol 2":      {perm: "default", recordChanges: map[string]any{"peerProtocol": 2}},
		"protocol string": {perm: "default", recordChanges: map[string]any{"peerProtocol": "1"}},
		"no pipe":         {perm: "default", recordChanges: map[string]any{"messagingSocketPath": "/tmp/x.sock"}},
		"other session":   {perm: "default", recordChanges: map[string]any{"sessionId": "s2"}},
		"wrong start":     {perm: "default", recordChanges: map[string]any{"procStart": "1"}},
		"no record":       {perm: "default", noRecord: true},
		"plan":            {perm: "plan"},
		"manual":          {perm: "manual"},
		"no mode":         {},
	} {
		f.bound(t, o)
		if h := f.p.attachPipeRecord(); h != nil {
			t.Errorf("%s: the pipe record %v", name, h)
		}
	}
	f.bound(t, boundOpts{perm: "default"})
	bindTo(t, f.dir, "s1", "ins_SomeOtherCell", 2)
	f.p.attachPipeForget()
	if h := f.p.attachPipeRecord(); h != nil {
		t.Errorf("another cell's binding: %v", h)
	}
	f.bound(t, boundOpts{perm: "default"})
	t.Setenv(AttachPipeEnv, "0")
	attachPipeOn = func() bool { return attachWin && os.Getenv(AttachPipeEnv) != "0" }
	if h := f.p.attachPipeRecord(); h != nil {
		t.Errorf("A4SX_ATTACH_PIPE=0: %v", h)
	}
}

// D-B: a hold or refuse setting (or an unknown value) refuses with its reason, with or without a watcher; never
// the watcher, never the pipe.
func TestAttachPipeDBRefusesOrHoldsWithItsReason(t *testing.T) {
	cases := []struct {
		value any
		where string
		why   string
	}{{"refuse", "project", "refused_by_host"}, {"refuse", "user", "refused_by_host"},
		{"refuse", "dropin", "refused_by_host"}, {"hold", "local", "held_by_host"}, {"hold", "managed", "held_by_host"},
		{"something-new", "project", "held_by_host"}, {" Accept ", "user", "held_by_host"}, {1, "user", "held_by_host"},
		{nil, "user", "held_by_host"}}
	for _, watcher := range []bool{false, true} {
		for i, c := range cases {
			f := newPipeFixture(t)
			f.bound(t, boundOpts{perm: "default"})
			f.settings(t, c.value, c.where)
			var conn net.Conn
			var br *bufio.Reader
			if watcher {
				conn, br = f.openWatch(t)
			}
			info := &deliverInfo{}
			mid := "m" + strconv.Itoa(i)
			if f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), mid, deliverOpts{info: info}) {
				t.Fatalf("%v in %s: delivered", c.value, c.where)
			}
			if info.Nack != c.why || len(f.fp.written()) != 0 {
				t.Fatalf("%v in %s: nack %q, pipe %v", c.value, c.where, info.Nack, f.fp.written())
			}
			if !pipeLogHas(t, f.p, "attach_host_setting", "reason", c.why, "msg_id", mid) {
				t.Fatalf("%v in %s: no attach_host_setting event", c.value, c.where)
			}
			if watcher && !noPeerLine(t, conn, br) {
				t.Fatalf("%v in %s: the watcher got it", c.value, c.where)
			}
		}
	}
}

// A settings file with a UTF-8 BOM (PowerShell writes one) is read as
// written, not taken for unreadable (which would hold everything).
func TestAttachPipeDBSettingsWithABOMAreRead(t *testing.T) {
	for _, c := range []struct{ value, why string }{{"refuse", "refused_by_host"}, {"hold", "held_by_host"},
		{"accept", ""}} {
		f := newPipeFixture(t)
		f.bound(t, boundOpts{perm: "bypassPermissions"})
		body, _ := json.Marshal(map[string]any{"crossSessionInbound": c.value})
		if err := os.WriteFile(filepath.Join(f.cfg, "settings.json"), append([]byte("\xef\xbb\xbf"), body...),
			0o600); err != nil {
			t.Fatal(err)
		}
		info := &deliverInfo{}
		ok := f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m-bom", deliverOpts{info: info})
		if c.why != "" && (ok || info.Nack != c.why) {
			t.Fatalf("%s with a BOM: ok %v, nack %q", c.value, ok, info.Nack)
		}
		if c.why == "" && (!ok || len(f.fp.written()) != 2) { // a user-layer accept, BOM or not
			t.Fatalf("accept with a BOM: ok %v, nack %q, pipe %v", ok, info.Nack, f.fp.written())
		}
	}
	// a second BOM is not skipped (utf-8-sig drops one): the file is unreadable, so held
	if v, st := attachSettingsValueBytes(t, "\xef\xbb\xbf\xef\xbb\xbf{}"); st != "bad" {
		t.Fatalf("two BOMs: %q %q", v, st)
	}
}

func attachSettingsValueBytes(t *testing.T, body string) (string, string) {
	p := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return attachSettingsValue(p)
}

func TestAttachPipeDBUnreadableIsHeldUnsetDelivers(t *testing.T) {
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	p := filepath.Join(f.work, ".claude", "settings.json")
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	_ = os.WriteFile(p, []byte("{not json"), 0o600)
	info := &deliverInfo{}
	if f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m2", deliverOpts{info: info}) ||
		info.Nack != "held_by_host" {
		t.Fatalf("unreadable: nack %q", info.Nack)
	}
	_ = os.WriteFile(p, []byte(`{"permissions": {}}`), 0o600)
	if !f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m3", deliverOpts{}) ||
		len(f.fp.written()) != 2 {
		t.Fatalf("unset: pipe %v", f.fp.written())
	}
}

func TestAttachPipeDBSameRuleOnTheWatcherPathAndNoticesStillReachIt(t *testing.T) {
	f := newPipeFixture(t)
	attachPipeOn = func() bool { return false } // Linux / macOS: the watcher only
	f.bound(t, boundOpts{perm: "default"})
	f.settings(t, "refuse", "project")
	conn, br := f.openWatch(t)
	info := &deliverInfo{}
	if f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m4", deliverOpts{info: info}) ||
		info.Nack != "refused_by_host" {
		t.Fatalf("watcher path: nack %q", info.Nack)
	}
	attachPipeOn = func() bool { return true }
	f.p.attachPipeForget()
	if !f.p.Deliver("a4sx", "", "prompting", "[a4sx notice] link down", "n1", deliverOpts{notice: true}) {
		t.Fatal("a4sx's notice didn't reach the watcher")
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(l, "a4sx.notice") {
			if !strings.Contains(l, "link down") || len(f.fp.written()) != 0 {
				t.Fatalf("notice %q, pipe %v", l, f.fp.written())
			}
			break
		}
	}
}

func TestAttachPipeDBTextsArePinned(t *testing.T) {
	want := map[string]string{
		"refused_by_host": "the receiving session doesn't accept messages from other sessions (a setting of its own), so it wasn't delivered",
		"held_by_host":    "the receiving session is set to hold messages from other sessions (or its setting couldn't be read), and a4sx can't hold it there yet, so it wasn't delivered. Ask that cell's person.",
	}
	for k, v := range want {
		if got, ok := NoticeReasons[k]; !ok || got != v {
			t.Errorf("%s: %q", k, got)
		}
	}
}

func TestAttachPipeAcceptLayers(t *testing.T) {
	// a project-scope accept doesn't count: the stamp rule still applies (a bypass stamp in a prompting session)
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	f.settings(t, "accept", "project")
	if h := f.p.attachPipeRecord(); h == nil || h["permClass"] != "prompting" {
		t.Fatalf("project accept: %v", h)
	}
	for _, where := range []string{"user", "managed"} {
		f := newPipeFixture(t)
		f.bound(t, boundOpts{perm: "default"})
		f.settings(t, "accept", where)
		if !f.p.Deliver("alice (a cell)", "", "bypass", relayed("alice", "hi"), "m1", deliverOpts{}) ||
			len(f.fp.written()) != 2 {
			t.Fatalf("%s accept: pipe %v", where, f.fp.written())
		}
	}
}

// B1: a message the host would hold (its stamp and the session's class differ) goes to the watcher.
func TestAttachPipeWouldHoldGoesToTheWatcher(t *testing.T) {
	for _, c := range []struct {
		perm, stamp string
		holds       bool
	}{{"default", "prompting", false}, {"auto", "prompting", false}, {"default", "bypass", true},
		{"bypassPermissions", "prompting", true}, {"bypassPermissions", "bypass", false}} {
		f := newPipeFixture(t)
		f.bound(t, boundOpts{perm: c.perm})
		conn, br := f.openWatch(t)
		if !f.p.Deliver("alice (a cell)", "", c.stamp, relayed("alice", "hi"), "m1", deliverOpts{}) {
			t.Fatalf("%v: not delivered", c)
		}
		if c.holds {
			if len(f.fp.written()) != 0 || !strings.Contains(peerLine(t, conn, br)["body"].(string), "hi") ||
				!pipeLogHas(t, f.p, "attach_pipe_skip", "reason", "would_hold", "msg_id", "m1") {
				t.Fatalf("%v: pipe %v", c, f.fp.written())
			}
		} else if len(f.fp.written()) != 2 {
			t.Fatalf("%v: pipe %v", c, f.fp.written())
		}
	}
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "bypassPermissions"})
	if f.p.Harness() == nil {
		t.Fatal("not present")
	}
	if f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m2", deliverOpts{}) ||
		len(f.fp.written()) != 0 || !pipeLogHas(t, f.p, "drop", "reason", "attach_no_watcher", "msg_id", "m2") {
		t.Fatal("a held message without a watcher must be not_ready, not inbox")
	}
}

func TestAttachPipeClassesFollowTheHostsRule(t *testing.T) {
	set := func(k ...string) map[string]bool {
		m := map[string]bool{}
		for _, x := range k {
			m[x] = true
		}
		return m
	}
	if attachPipeClass("bypassPermissions", set()) != "bypass" {
		t.Error("bypass")
	}
	for _, m := range []string{"default", "acceptEdits", "auto", "dontAsk"} {
		if attachPipeClass(m, set()) != "prompting" {
			t.Error(m)
		}
	}
	if attachPipeClass("plan", set()) != "" || attachPipeClass("", set()) != "" ||
		attachPipeClass("default", set("accept", "hold")) != "" {
		t.Error("unknown classes")
	}
	if attachInboundVerdict(set("accept", "refuse", "hold")) != "refuse" || attachInboundVerdict(set("hold")) != "hold" ||
		attachInboundVerdict(set("accept")) != "" {
		t.Error("verdicts")
	}
	if attachPipeClass("", set("accept")) != "accept" || attachPipeHolds("accept", "bypass") {
		t.Error("accept")
	}
}

// S5: the auth line, then the frame (msg_id = the native id), and nothing to a watcher; a control frame goes in too.
func TestAttachPipeAuthThenFrameAndNothingToAWatcher(t *testing.T) {
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	conn, br := f.openWatch(t)
	if !f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m4", deliverOpts{nativeID: "n4"}) {
		t.Fatal("not delivered")
	}
	w := f.fp.written()
	if len(w) != 2 || w[0]["type"] != "auth" || w[0]["token"] != pipeTestToken || w[1]["msg_id"] != "n4" ||
		w[1]["type"] != "user" {
		t.Fatalf("pipe: %v", w)
	}
	if b, _ := json.Marshal(w[1]["message"]); !strings.Contains(string(b), "hi") {
		t.Fatalf("frame: %s", b)
	}
	if !pipeLogHas(t, f.p, "delivered", "msg_id", "m4", "from_name", "alice (a cell)", "mode", "prompting") {
		t.Fatal("no delivered event")
	}
	if !noPeerLine(t, conn, br) {
		t.Fatal("the watcher got it too")
	}
	if !f.p.Deliver("bob (receipt)", "", "prompting", "", "c1", deliverOpts{ctl: pyjson.Obj{{K: "type", V: "control"}}}) {
		t.Fatal("control frame")
	}
	if w := f.fp.written(); len(w) != 4 || w[3]["type"] != "control" {
		t.Fatalf("pipe: %v", w)
	}
}

func TestAttachPipeFailuresAndUncertainty(t *testing.T) {
	// a pipe served by another process gets nothing; the watcher takes it
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	f.fp.serverPid = os.Getpid() + 99991
	conn, br := f.openWatch(t)
	if !f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m5", deliverOpts{}) ||
		len(f.fp.written()) != 0 || !strings.Contains(peerLine(t, conn, br)["body"].(string), "hi") {
		t.Fatal("foreign server")
	}
	// the pipe is gone (nothing went out) and no watcher: not ready
	f = newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	f.fp.fail = "open"
	if f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m6", deliverOpts{}) ||
		!pipeLogHas(t, f.p, "drop", "reason", "harness_unreachable:FileNotFoundError", "msg_id", "m6") {
		t.Fatal("pipe gone")
	}
	// a write that may have gone out: uncertain, never to the watcher as well (a message, and a notice: N1)
	f = newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	f.fp.fail = "handed"
	conn, br = f.openWatch(t)
	info := &deliverInfo{}
	if f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m7", deliverOpts{info: info}) ||
		!info.Uncertain {
		t.Fatal("handed: not uncertain")
	}
	if f.p.Deliver("a4sx", "", "prompting", "[a4sx notice] link down", "n1", deliverOpts{notice: true}) {
		t.Fatal("a notice that may have gone out was sent again")
	}
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			break
		}
		if strings.Contains(l, "link down") || strings.Contains(l, "a4sx.peer_message") {
			t.Fatalf("the watcher got %q", l)
		}
	}
}

func TestAttachPipeTooLargeIsDroppedBeforeThePipe(t *testing.T) {
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	if f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", strings.Repeat("x", AttachTextMax+1)), "m10",
		deliverOpts{}) || len(f.fp.written()) != 0 ||
		!pipeLogHas(t, f.p, "drop", "reason", "too_large_after_normalise", "msg_id", "m10") {
		t.Fatal("over 32 KiB")
	}
}

// S2 / S-B / S-C: without the session's key nothing goes into the pipe; a key without its start is no key.
func TestAttachPipeKeyRules(t *testing.T) {
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default", noKey: true})
	conn, br := f.openWatch(t)
	if !f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m8", deliverOpts{}) ||
		len(f.fp.written()) != 0 || !strings.Contains(peerLine(t, conn, br)["body"].(string), "hi") ||
		!pipeLogHas(t, f.p, "harness_no_key", "pid", os.Getpid()) {
		t.Fatal("no key with a watcher")
	}
	f = newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default", noKey: true})
	if f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m9", deliverOpts{}) ||
		len(f.fp.written()) != 0 {
		t.Fatal("no key, no watcher")
	}
	f = newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	if tok := attachToken(f.p.Harness()); tok != pipeTestToken {
		t.Fatalf("the token from the session's own folder: %q", tok)
	}
	// S-B: the key is gone by write time: nothing written
	rec := f.p.Harness()
	_ = os.Remove(filepath.Join(f.sess, strconv.Itoa(os.Getpid())+"."+ccpipe.KeyHash(f.pipe)+".key"))
	if f.p.deliverPipe(rec, f.pipe, "alice", "", "prompting", "hi", "m7", "", nil, &deliverInfo{}) ||
		len(f.fp.written()) != 0 || !pipeLogHas(t, f.p, "harness_no_key", "pid", os.Getpid()) {
		t.Fatal("S-B")
	}
	f.bound(t, boundOpts{perm: "default", keyNoStart: true})
	if tok := attachToken(f.p.Harness()); tok != "" {
		t.Fatalf("S-C: a key without its start: %q", tok)
	}
}

func TestAttachPipeStatusSaysInbox(t *testing.T) {
	f := newPipeFixture(t)
	writeJSON(t, filepath.Join(f.dir, "sessions.json"), map[string]any{"v": 1, "seq": 1, "regs": []any{}})
	f.p.attachPipeForget()
	inbox := func() any {
		for _, kv := range f.ep.status(true, false) {
			if kv.K == "inbox" {
				return kv.V
			}
		}
		return "missing"
	}
	if inbox() != false {
		t.Fatal("unbound: inbox")
	}
	f.bound(t, boundOpts{perm: "default"})
	if inbox() != true {
		t.Fatal("bound: no inbox")
	}
	f.bound(t, boundOpts{perm: "plan"})
	if inbox() != false {
		t.Fatal("plan: inbox")
	}
}

// N-A: the newest bound live session decides; an older process of the same session never gets the pipe.
func TestAttachPipeNewestRegDecides(t *testing.T) {
	f := newPipeFixture(t)
	old := os.Getppid() // a live process, as the older one
	oldStart, err := pf.ProcStart(old)
	if err != nil {
		t.Skip("the parent's start can't be read here")
	}
	f.bound(t, boundOpts{perm: "default", pid: old, start: oldStart})
	writeJSON(t, filepath.Join(f.dir, "sessions.json"), map[string]any{"v": 1, "seq": 3, "regs": []any{
		map[string]any{"host_pid": old, "proc_start": oldStart, "session_id": "s1", "seq": 1, "cwd": f.work,
			"cc_config": f.cfg},
		map[string]any{"host_pid": os.Getpid(), "proc_start": f.start, "session_id": "s1", "seq": 3, "cwd": f.work,
			"cc_config": f.cfg}}})
	f.p.attachPipeForget()
	if h := f.p.attachPipeRecord(); h != nil {
		t.Fatalf("an older process got the pipe: %v", h)
	}
}

// S-A: the mode file decides; a missing one is unknown.
func TestAttachPipeModeFileDecides(t *testing.T) {
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	if h := f.p.Harness(); h["permClass"] != "prompting" {
		t.Fatal(h)
	}
	writeJSON(t, filepath.Join(f.dir, "modes", "s1.json"), map[string]any{"v": 1, "perm_mode": "bypassPermissions"})
	if h := f.p.Harness(); h["permClass"] != "bypass" {
		t.Fatal(h)
	}
	_ = os.Remove(filepath.Join(f.dir, "modes", "s1.json"))
	if h := f.p.Harness(); h != nil && h["messagingSocketPath"] != nil {
		t.Fatal(h)
	}
}

// re-review BLOCK 2: a watcher's session with no reg still decides by the layers the proxy can read.
// M1b review S1: a managed-settings.d that exists but can't be listed (here a regular file: ENOTDIR, which holds for
// root too) is "hold", like Python's OSError branch; only a missing one is skipped. Checked by the verdict and on
// the delivery path (nack held_by_host, nothing written to the pipe).
func TestAttachPipeDBUnlistableDropInFolderIsHeld(t *testing.T) {
	f := newPipeFixture(t)
	f.bound(t, boundOpts{perm: "default"})
	d := filepath.Join(f.managed, "managed-settings.d")
	if got := attachCCInbound(f.cfg, f.work); len(got) != 0 {
		t.Fatalf("no drop-in folder: %v", got)
	}
	if err := os.WriteFile(d, []byte("not a folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := attachCCInbound(f.cfg, f.work); !got["hold"] || len(got) != 1 {
		t.Fatalf("drop-in folder is a file: %v", got)
	}
	f.settings(t, "accept", "user") // an accept elsewhere doesn't win over the hold
	info := &deliverInfo{}
	if f.p.Deliver("alice (a cell)", "", "prompting", relayed("alice", "hi"), "m1", deliverOpts{info: info}) ||
		info.Nack != "held_by_host" || len(f.fp.written()) != 0 {
		t.Fatalf("delivered past the hold: nack %q pipe %v", info.Nack, f.fp.written())
	}
}

func TestAttachPipeNoRegStillReadsTheManagedLayers(t *testing.T) {
	f := newPipeFixture(t)
	t.Setenv("CLAUDE_CONFIG_DIR", f.cfg)
	f.settings(t, "refuse", "managed")
	if v := f.p.attachVerdictFor(map[string]any{"pid": 1, "procStart": "1", "sessionId": "no-reg"}); v != "refuse" {
		t.Fatalf("verdict %q", v)
	}
	_ = os.Remove(filepath.Join(f.managed, "managed-settings.json"))
	f.settings(t, "hold", "user")
	if v := f.p.attachVerdictFor(map[string]any{"pid": 1, "procStart": "1", "sessionId": "no-reg"}); v != "hold" {
		t.Fatalf("verdict %q", v)
	}
}
