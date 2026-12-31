package proxy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/harness"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const attachTestIID = "ins_AttachTest01"

// attachFixture: an attach dir whose sessions.json registers this test process (pid, start) as the claude
// process of session "s1", bound to attachTestIID in bindings.json; and a minimal proxy with its endpoint running.
type attachFixture struct {
	dir  string
	p    *Proxy
	ep   *attachEndpoint
	host string
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func bindTo(t *testing.T, dir, sid, iid string, seq int) {
	writeJSON(t, filepath.Join(dir, "bindings.json"), map[string]any{"v": 1, "sessions": map[string]any{
		sid: map[string]any{"seq": seq, "instance_id": iid, "mesh_name": "Team\u202eMesh"}}})
}

func newAttachFixture(t *testing.T) *attachFixture {
	t.Helper()
	dir := t.TempDir()
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	writeJSON(t, filepath.Join(dir, "sessions.json"), map[string]any{"v": 1, "seq": 2, "regs": []any{
		map[string]any{"host_pid": os.Getpid(), "proc_start": start, "session_id": "s1", "seq": 1},
		map[string]any{"host_pid": 999999, "proc_start": "1", "session_id": "dead", "seq": 2}}})
	bindTo(t, dir, "s1", attachTestIID, 2)
	p := &Proxy{Agent: "cella", State: t.TempDir(), launch: "L1",
		conf:   map[string]any{"harness": AttachHarness, "attach_dir": dir, "attach_cell": attachTestIID},
		byName: map[string]string{"bob": "Ibob"}, mirrors: map[string]*Mirror{}, cells: map[string]*cellMem{},
		links: map[string]*Link{}, nativeIn: NewOMap[string, *rcptEnt](), mdeliv: map[int64]*mdeliv{}, rcptKept: map[string]bool{}}
	ep := newAttachEndpoint(p, dir, attachTestIID)
	if err := ep.start(); err != nil {
		t.Fatal(err)
	}
	p.attachEP = ep
	t.Cleanup(ep.stop)
	return &attachFixture{dir: dir, p: p, ep: ep, host: strconv.Itoa(os.Getpid()) + ":" + start}
}

func (f *attachFixture) req(t *testing.T, method, path string, hdr map[string]string, body string) (int, map[string]any) {
	t.Helper()
	r, _ := http.NewRequest(method, "http://127.0.0.1:"+strconv.Itoa(f.ep.port)+path, strings.NewReader(body))
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	m, _ := pyjson.LoadsObject(b)
	return resp.StatusCode, m
}

func (f *attachFixture) auth(extra map[string]string) map[string]string {
	h := map[string]string{"Authorization": "Bearer " + f.ep.token}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

// The state file says where the endpoint listens; the HTTP rules are AttachHandler's: Origin first (403, even with
// the token), then the token (401), then the routes.
func TestAttachEndpointAuthAndRoutes(t *testing.T) {
	f := newAttachFixture(t)
	st := attachReadJSON(f.ep.statePath)
	if port, _ := pyjson.Int(st["port"]); int(port) != f.ep.port || st["token"] != f.ep.token ||
		st["instance_id"] != attachTestIID || st["impl"] != "go" {
		t.Fatalf("state file: %v", st)
	}
	if code, m := f.req(t, "GET", "/v1/peers", f.auth(map[string]string{"Origin": "null"}), ""); code != 403 ||
		m["error"] != "origin" {
		t.Fatalf("Origin: %d %v", code, m)
	}
	if code, _ := f.req(t, "GET", "/v1/peers", nil, ""); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := f.req(t, "GET", "/v1/peers", map[string]string{"Authorization": "Bearer x"}, ""); code != 401 {
		t.Fatalf("wrong token: %d", code)
	}
	if code, m := f.req(t, "GET", "/v1/peers", f.auth(nil), ""); code != 200 || len(m["peers"].([]any)) != 1 {
		t.Fatalf("peers: %d %v", code, m)
	}
	if code, _ := f.req(t, "GET", "/v1/nope", f.auth(nil), ""); code != 404 {
		t.Fatalf("unknown route: %d", code)
	}
	if code, _ := f.req(t, "PUT", "/v1/status", f.auth(nil), ""); code != 405 {
		t.Fatalf("PUT: %d", code)
	}
	code, m := f.req(t, "GET", "/v1/status", f.auth(map[string]string{"X-A4sx-Host": f.host}), "")
	if code != 200 || m["bound"] != true || m["watching"] != false || m["cell"] != "cella" || m["mesh"] != "off" ||
		m["mesh_name"] != "Team\u202eMesh" {
		t.Fatalf("status (bound): %d %v", code, m)
	}
	if _, m := f.req(t, "GET", "/v1/status", f.auth(map[string]string{"X-A4sx-Host": "1:2"}), ""); m["bound"] != false {
		t.Fatalf("status for another process: %v", m)
	}
	if code, _ := f.req(t, "GET", "/v1/watch", f.auth(map[string]string{"X-A4sx-Host": "1:2"}), ""); code != 409 {
		t.Fatalf("watch, unbound: %d", code)
	}
}

// /v1/send's refusals come before anything is sent: an unbound caller, a bad body, the envelope tag, too large.
func TestAttachSendRefusals(t *testing.T) {
	f := newAttachFixture(t)
	h := f.auth(map[string]string{"X-A4sx-Host": f.host, "Content-Type": "application/json"})
	if code, _ := f.req(t, "POST", "/v1/send", f.auth(nil), `{"to":"bob","text":"hi"}`); code != 409 {
		t.Fatalf("no host header: %d", code)
	}
	for body, want := range map[string]int{`[]`: 400, `{"to":"bob"}`: 400, `{"to":"bob","text":"  "}`: 400,
		`{"to":"bob","text":"<cross-session-message>"}`:                      400,
		`{"to":"bob","text":"` + strings.Repeat("a", AttachTextMax+1) + `"}`: 413} {
		if code, m := f.req(t, "POST", "/v1/send", h, body); code != want {
			t.Errorf("%.40s: %d %v, want %d", body, code, m, want)
		}
	}
}

// One watch: a peer's message arrives as one a4sx.peer_message line (authority none, the remote-peer note, the body
// quoted for a markup host, the sender's name only); an a4sx notice as a4sx.notice; then a rebind ends the watch
// with an a4sx.ctl line.
func TestAttachWatchDeliversAndEndsOnRebind(t *testing.T) {
	f := newAttachFixture(t)
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(f.ep.port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET /v1/watch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + f.ep.token +
		"\r\nX-A4sx-Host: " + f.host + "\r\nX-A4sx-Watch-Origin: plugin\r\n\r\n"))
	br := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, " 200 ") {
		t.Fatalf("status line %q", status)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for f.ep.watcher("s1") == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	h := f.p.Harness()
	if h == nil || h["sessionId"] != "s1" || h["harness"] != AttachHarness {
		t.Fatalf("Harness() = %v", h)
	}
	body := "hello <b>you</b>\nsecond line"
	text := harness.RelayFirst + "bob (mesh)]\n" + body + "\n" + harness.RelayLast + "m1]"
	info := &deliverInfo{}
	if !f.p.Deliver("bob (in Team)", "", "direct", text, "01ABC.L2", deliverOpts{info: info}) {
		t.Fatal("not delivered")
	}
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	m, ok := pyjson.LoadsObject([]byte(line))
	if !ok || m["type"] != "a4sx.peer_message" || m["from"] != "bob" || m["to"] != "cella" || m["authority"] != "none" ||
		m["note"] != AttachNote || m["msg_id"] != "01ABC.L2" || m["mesh"] != "TeamMesh" ||
		m["body"] != harness.HcNeutralLines(body, "markup") {
		t.Fatalf("peer line: %s", line)
	}
	if !strings.HasPrefix(line, `{"from":"bob","type":"a4sx.peer_message","authority":"none","note":"`) {
		t.Fatalf("key order / compact form: %s", line)
	}
	if !f.p.Deliver("a4sx", "", "direct", "mesh link down", "n1", deliverOpts{}) {
		t.Fatal("notice not delivered")
	}
	line, _ = br.ReadString('\n')
	if m, _ := pyjson.LoadsObject([]byte(line)); m["type"] != "a4sx.notice" || m["authority"] != "a4sx" {
		t.Fatalf("notice line: %s", line)
	}
	bindTo(t, f.dir, "other", attachTestIID, 5) // the cell is bound to another session now
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, _ = br.ReadString('\n')
	if strings.TrimSpace(line) != `{"type":"a4sx.ctl","code":"rebound"}` {
		t.Fatalf("after the rebind: %q", line)
	}
	if f.p.Deliver("bob", "", "direct", text, "01ABD.L2", deliverOpts{}) {
		t.Fatal("delivered with no watcher")
	}
}

// A second watch of the same session replaces the first, which hears why.
func TestAttachSecondWatchReplacesTheFirst(t *testing.T) {
	f := newAttachFixture(t)
	open := func() (net.Conn, *bufio.Reader) {
		c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(f.ep.port))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte("GET /v1/watch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + f.ep.token +
			"\r\nX-A4sx-Host: " + f.host + "\r\n\r\n"))
		br := bufio.NewReader(c)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if l == "\r\n" {
				return c, br
			}
		}
	}
	c1, br1 := open()
	defer c1.Close()
	deadline := time.Now().Add(3 * time.Second)
	for f.ep.watcher("s1") == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c2, _ := open()
	defer c2.Close()
	if l, _ := br1.ReadString('\n'); strings.TrimSpace(l) != `{"type":"a4sx.ctl","code":"replaced"}` {
		t.Fatalf("the replaced watch heard %q", l)
	}
}

// attach_resolve: the newest reg of exactly that process; a fork never inherits an older binding; prune drops the
// regs of dead processes.
func TestAttachResolveAndPrune(t *testing.T) {
	dir := t.TempDir()
	start, _ := pf.ProcStart(os.Getpid())
	writeJSON(t, filepath.Join(dir, "sessions.json"), map[string]any{"v": 1, "seq": 3, "regs": []any{
		map[string]any{"host_pid": os.Getpid(), "proc_start": start, "session_id": "a", "seq": 1},
		map[string]any{"host_pid": os.Getpid(), "proc_start": start, "session_id": "b", "seq": 3, "fork": true},
		map[string]any{"host_pid": 999999, "proc_start": "7", "session_id": "gone", "seq": 2}}})
	writeJSON(t, filepath.Join(dir, "bindings.json"), map[string]any{"sessions": map[string]any{
		"b": map[string]any{"seq": 2, "instance_id": attachTestIID}}})
	if _, _, ok := attachResolve(dir, os.Getpid(), start); ok {
		t.Fatal("a fork took a binding older than itself")
	}
	bindTo(t, dir, "b", attachTestIID, 4)
	if sid, _, ok := attachResolve(dir, os.Getpid(), start); !ok || sid != "b" {
		t.Fatalf("resolve: %q %v", sid, ok)
	}
	if _, _, ok := attachResolve(dir, os.Getpid(), "wrong"); ok {
		t.Fatal("another start resolved")
	}
	if !attachPrune(dir) {
		t.Fatal("nothing pruned")
	}
	_, regs := attachRegs(dir)
	if len(regs) != 2 {
		t.Fatalf("after prune: %d regs", len(regs))
	}
	if attachPrune(dir) {
		t.Fatal("pruned twice")
	}
}

// The run lock: a second holder of the same cell's lock is refused (AttachSingleInstance exits then).
func TestAttachRunLockIsExclusive(t *testing.T) {
	dir := t.TempDir()
	AttachSingleInstance(dir, attachTestIID)
	t.Cleanup(func() { attachRunLock.Close(); attachRunLock = nil })
	f, err := pf.OpenNoFollow(attachRunLockPath(dir, attachTestIID), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pf.LockNB(f.Fd()); err == nil {
		t.Fatal("a second lock of the same cell was granted")
	}
}

// openWatch opens GET /v1/watch for the fixture's session and waits until the endpoint has its watcher.
func (f *attachFixture) openWatch(t *testing.T) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(f.ep.port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_, _ = c.Write([]byte("GET /v1/watch HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + f.ep.token +
		"\r\nX-A4sx-Host: " + f.host + "\r\n\r\n"))
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if l == "\r\n" {
			break
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for f.ep.watcher("s1") == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	return c, br
}

func relayed(from, body string) string {
	return harness.RelayFirst + from + "]\n" + body + "\n" + harness.RelayLast + "m]"
}

// The Python cases of test_cc_attach_proxy.py, ported: a control frame is never written; a body over 32 KiB
// (before or after the transform) is dropped; only a well-formed msg_id reaches the watch; the sender name is the
// proxy's label cleaned to [A-Za-z0-9._-], at most 64; a watcher that goes away withdraws the harness.
func TestAttachDeliveryRules(t *testing.T) {
	f := newAttachFixture(t)
	c, br := f.openWatch(t)
	if f.p.Deliver("bob", "", "direct", relayed("bob", "x"), "m1", deliverOpts{ctl: pyjson.Obj{{K: "type", V: "x"}}}) {
		t.Fatal("a control frame was written")
	}
	for _, body := range []string{strings.Repeat("a", AttachTextMax+1), strings.Repeat("<", AttachTextMax/4+1)} {
		if f.p.Deliver("bob", "", "direct", relayed("bob", body), "m2", deliverOpts{}) {
			t.Fatalf("a body of %d bytes (%d after the transform) was delivered", len(body),
				len(harness.HcNeutralLines(body, "markup")))
		}
	}
	if !f.p.Deliver("bo b!/../x"+strings.Repeat("z", 80)+" (in Team)", "", "direct", relayed("bob", "hi"),
		"not a\nwell formed id", deliverOpts{}) {
		t.Fatal("not delivered")
	}
	line, _ := br.ReadString('\n')
	m, _ := pyjson.LoadsObject([]byte(line))
	if m["msg_id"] != nil {
		t.Fatalf("a malformed msg_id reached the watch: %v", m["msg_id"])
	}
	if name, _ := m["from"].(string); name != ("bob..x" + strings.Repeat("z", 58)) {
		t.Fatalf("from = %q", name)
	}
	c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for f.p.Harness() != nil && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if f.p.Harness() != nil {
		t.Fatal("the harness outlived its watcher")
	}
}

// M1a review B1: the watch's recheck moves its session id (/clear, /compact carry the binding to a new session of
// the same claude process) while Harness() routes messages: under `go test -race` this caught the unguarded read.
// Several readers run flat out while the session moves s1 -> s2 -> s3, each move after a recheck.
func TestAttachSessionFollowAndHarnessDontRace(t *testing.T) {
	f := newAttachFixture(t)
	f.openWatch(t)
	start, _ := pf.ProcStart(os.Getpid())
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = f.p.Harness()
				}
			}
		}()
	}
	defer func() { close(stop); wg.Wait() }()
	for n, sid := range []string{"s2", "s3"} {
		writeJSON(t, filepath.Join(f.dir, "sessions.json"), map[string]any{"v": 1, "seq": 3 + n, "regs": []any{
			map[string]any{"host_pid": os.Getpid(), "proc_start": start, "session_id": sid, "seq": 3 + n}}})
		bindTo(t, f.dir, sid, attachTestIID, 10+n)
		deadline := time.Now().Add(AttachRecheck*3 + time.Second)
		for f.ep.watcher(sid) == nil && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if f.ep.watcher(sid) == nil {
			t.Fatalf("the watch didn't follow the session to %s", sid)
		}
	}
	if h := f.p.Harness(); h == nil || h["sessionId"] != "s3" || f.ep.watcher("s1") != nil {
		t.Fatalf("harness %v", h)
	}
}

// M1a review L2: headers over AttachHeaderMax in total get Python's JSON 431, before the Origin check.
func TestAttachOversizedHeadersAre431First(t *testing.T) {
	f := newAttachFixture(t)
	h := f.auth(map[string]string{"Origin": "null", "X-Pad": strings.Repeat("a", AttachHeaderMax)})
	if code, m := f.req(t, "GET", "/v1/peers", h, ""); code != 431 || m["error"] != "headers_too_large" {
		t.Fatalf("oversized headers: %d %v", code, m)
	}
	h = f.auth(map[string]string{"X-Pad": strings.Repeat("a", AttachHeaderMax/2)})
	if code, _ := f.req(t, "GET", "/v1/peers", h, ""); code != 200 {
		t.Fatalf("headers under the limit: %d", code)
	}
}

// halfConn takes the first n bytes of a write, then fails: a watch connection that went away mid-line.
type halfConn struct {
	net.Conn
	n int
}

func (c *halfConn) Write(b []byte) (int, error) {
	if len(b) > c.n {
		return c.n, io.ErrClosedPipe
	}
	return len(b), nil
}
func (c *halfConn) Close() error                     { return nil }
func (c *halfConn) SetWriteDeadline(time.Time) error { return nil }

// M1a review (missing test): a line that failed after a byte went out is uncertain, never sent again; one that
// failed before any byte went out is not.
func TestAttachWriteFailureUncertainOnlyAfterAByte(t *testing.T) {
	for _, c := range []struct {
		n         int
		uncertain bool
	}{{10, true}, {0, false}} {
		f := newAttachFixture(t)
		w := &attachWatcher{sid: "s1", pid: os.Getpid(), conn: &halfConn{n: c.n}, t: time.Now()}
		f.ep.addWatcher(w)
		info := &deliverInfo{}
		if f.p.Deliver("bob", "", "direct", relayed("bob", "hi"), "m1", deliverOpts{info: info}) {
			t.Fatalf("n=%d: delivered", c.n)
		}
		if info.Uncertain != c.uncertain {
			t.Fatalf("n=%d: uncertain = %v", c.n, info.Uncertain)
		}
	}
}

// M1a review L3 / nit: the cell id in Python's order (attach_cell, else mesh.cell); a non-string mesh_id is str()'d.
func TestAttachCellOrderAndMeshIDString(t *testing.T) {
	if got := attachCellOf(map[string]any{"attach_cell": "ins_A", "mesh": map[string]any{"cell": "ins_B"}}); got != "ins_A" {
		t.Fatalf("attach_cell first: %q", got)
	}
	if got := attachCellOf(map[string]any{"mesh": map[string]any{"cell": "ins_B"}}); got != "ins_B" {
		t.Fatalf("mesh.cell fallback: %q", got)
	}
	f := newAttachFixture(t)
	writeJSON(t, filepath.Join(f.dir, "bindings.json"), map[string]any{"v": 1, "sessions": map[string]any{
		"s1": map[string]any{"seq": 2, "instance_id": attachTestIID, "mesh_id": 42}}})
	f.openWatch(t)
	if w := f.ep.watcher("s1"); w == nil || w.mesh != "42" {
		t.Fatalf("mesh = %v", w)
	}
}

// ctlSpy wraps a watcher's connection: when the a4sx.ctl line is written (the watch goroutine holds w.mu then), it
// records whether the watcher was still in the endpoint's map and still taking messages at that moment.
type ctlSpy struct {
	net.Conn
	ep        *attachEndpoint
	w         *attachWatcher
	mu        sync.Mutex
	sawCtl    bool
	inMap     bool
	deliverOK bool
}

func (c *ctlSpy) Write(b []byte) (int, error) {
	if strings.Contains(string(b), `"a4sx.ctl"`) {
		c.ep.mu.Lock()
		in := c.ep.watchers[c.w.sid] == c.w
		c.ep.mu.Unlock()
		c.mu.Lock()
		c.sawCtl, c.inMap, c.deliverOK = true, in, !c.w.leaving // w.mu is held by this goroutine's send
		c.mu.Unlock()
	}
	return c.Conn.Write(b)
}

// M1a review 2 (BLOCK): a watch that ends (rebound / unbound / replaced) must leave the endpoint and stop taking
// messages BEFORE its control line goes out; otherwise a delivery between the two lands in a session that was just
// told to stop (and the sender hears `inbox`). Deterministic: the spy checks the state at the ctl write itself, and
// a delivery is forced into the window between leaving and the ctl line.
func TestAttachWatchLeavesBeforeItsControlLine(t *testing.T) {
	f := newAttachFixture(t)
	conn, br := f.openWatch(t)
	w := f.ep.watcher("s1")
	spy := &ctlSpy{ep: f.ep, w: w}
	w.mu.Lock()
	spy.Conn = w.conn
	w.conn = spy
	w.mu.Unlock()
	forced := make(chan bool, 1)
	old := attachWatchEndHook
	attachWatchEndHook = func() {
		forced <- f.p.Deliver("bob", "", "direct", relayed("bob", "late"), "01ABE.L2", deliverOpts{})
	}
	t.Cleanup(func() { attachWatchEndHook = old })
	bindTo(t, f.dir, "other", attachTestIID, 5) // rebound: the watch ends with a4sx.ctl rebound
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, _ := br.ReadString('\n')
	if strings.TrimSpace(line) != `{"type":"a4sx.ctl","code":"rebound"}` {
		t.Fatalf("after the rebind: %q (a message reached the ending watch?)", line)
	}
	if got := <-forced; got {
		t.Fatal("a delivery in the window between leaving and the control line was written")
	}
	spy.mu.Lock()
	defer spy.mu.Unlock()
	if !spy.sawCtl || spy.inMap || spy.deliverOK {
		t.Fatalf("at the ctl write: seen %v, still in the map %v, still taking messages %v", spy.sawCtl, spy.inMap,
			spy.deliverOK)
	}
}

// A watch that closes its sending side (its session is another cell) gets no more messages: such a message isn't
// delivered, and the cell's own session gets it once it is attached.
func TestAMessageAfterTheWatchStoppedWaitsForTheNextOne(t *testing.T) {
	f := newAttachFixture(t)
	conn, br := f.openWatch(t)
	if !f.p.Deliver("bob", "", "direct", relayed("bob", "before"), "01ABF.L1", deliverOpts{}) {
		t.Fatal("not delivered to the running watch")
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); f.ep.watcher("s1") != nil && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if f.p.Deliver("bob", "", "direct", relayed("bob", "after"), "01ABF.L2", deliverOpts{}) {
		t.Fatal("delivered to a watch that stopped")
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if rest, _ := io.ReadAll(br); !strings.Contains(string(rest), "before") || strings.Contains(string(rest), "after") {
		t.Fatalf("the stopped watch read %q", rest)
	}
	_, br = f.openWatch(t) // the cell's session, attached
	if !f.p.Deliver("bob", "", "direct", relayed("bob", "after"), "01ABF.L2", deliverOpts{}) {
		t.Fatal("not delivered to the next watch")
	}
	if line, _ := br.ReadString('\n'); !strings.Contains(line, "after") {
		t.Fatalf("the next watch read %q", line)
	}
}

// `mesh cell stop` on Windows asks the cell to end over this endpoint: only with its token, never from a web page.
func TestAttachShutdownEndpoint(t *testing.T) {
	f := newAttachFixture(t)
	called := make(chan struct{}, 9)
	f.ep.shutdownFn = func() { called <- struct{}{} }
	if code, _ := f.req(t, "POST", "/v1/shutdown", map[string]string{"Authorization": "Bearer wrong"}, ""); code != 401 {
		t.Fatalf("a wrong token: %d", code)
	}
	if code, _ := f.req(t, "POST", "/v1/shutdown", nil, ""); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := f.req(t, "POST", "/v1/shutdown", f.auth(map[string]string{"Origin": "null"}), ""); code != 403 {
		t.Fatalf("a web page: %d", code)
	}
	rq, _ := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/v1/shutdown", f.ep.port), nil)
	rq.Host = fmt.Sprintf("example.org:%d", f.ep.port)
	rq.Header.Set("Authorization", "Bearer "+f.ep.token)
	if res, err := http.DefaultClient.Do(rq); err != nil || res.StatusCode != 403 {
		t.Fatalf("under another host name: %v %v", res, err)
	} else {
		_ = res.Body.Close()
	}
	if code, _ := f.req(t, "GET", "/v1/shutdown", f.auth(nil), ""); code == 200 {
		t.Fatal("GET must not stop the cell")
	}
	select {
	case <-called:
		t.Fatal("a refused call stopped the cell")
	case <-time.After(100 * time.Millisecond):
	}
	if code, m := f.req(t, "POST", "/v1/shutdown", f.auth(nil), ""); code != 200 || m["ok"] != true {
		t.Fatalf("POST /v1/shutdown = %d %v", code, m)
	}
	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("the cell wasn't told to end")
	}
}
