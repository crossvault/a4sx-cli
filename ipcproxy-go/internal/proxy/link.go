package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mirror"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// Link is one link to a peer proxy. Reads on its own goroutine; writes go through a bounded queue drained by a
// writer with a send timeout, so a peer that stops reading only ever stalls (and loses) its own link.
type Link struct {
	p             *Proxy
	Peer          string
	conn          net.Conn
	Entry         *RegEntry
	bucket        *Bucket
	unwantedSince float64 // < 0: None
	q             chan []byte
	alive         atomic.Bool
	done          chan struct{}
	closeOnce     sync.Once
	sendTimeout   time.Duration
	Mesh          bool
	MeshLink      *mesh.MeshLink
	Kind          string
	lastRx        atomic.Int64
	annMu         sync.Mutex  // one announcement at a time, so a later state never overtakes an earlier one here
	annDue        atomic.Bool // the cell's state changed since this link was told (setPresent)
	annFailed     atomic.Bool // telling it failed: presenceTick tries again
	told          string      // under annMu: the last op announced here
	meshCell      [2]string   // a local link, under p.mu: the id and address its cell says it has in a mesh (sameCell)
}

func (l *Link) touchRx() {
	if l != nil {
		l.lastRx.Store(time.Now().Unix())
	}
}

func (l *Link) lastSeenUnix() int64 {
	if l == nil {
		return 0
	}
	sec := l.lastRx.Load()
	if l.MeshLink != nil {
		if t := l.MeshLink.LastRx(); !t.IsZero() && t.Unix() > sec {
			sec = t.Unix()
		}
	}
	return sec
}

func newLink(p *Proxy, peer string, c net.Conn, entry *RegEntry) *Link {
	qn := DefaultLinkQueue
	if v, ok := pyjson.Int(p.conf["link_queue"]); ok && v > 0 {
		qn = int(v)
	}
	st := DefaultLinkSendTimout
	if v, ok := pyjson.Number(p.conf["link_send_timeout_s"]); ok {
		st = v
	}
	l := &Link{p: p, Peer: peer, conn: c, Entry: entry, bucket: NewBucket(p.rate["burst"], p.rate["per_min"]),
		unwantedSince: -1, q: make(chan []byte, qn), done: make(chan struct{}),
		sendTimeout: time.Duration(st * float64(time.Second))}
	l.alive.Store(true)
	l.touchRx()
	return l
}

// Alive is link.alive.
func (l *Link) Alive() bool { return l != nil && l.alive.Load() }

func (l *Link) start() {
	go l.writer()
	go l.p.linkReader(l)
}

// Send queues one frame; false when the link is down or its queue is full (the link is then closed).
func (l *Link) Send(frame pyjson.Obj) bool {
	if !l.Alive() {
		return false
	}
	if l.Mesh && l.MeshLink != nil {
		v, err := pyjson.Loads([]byte(pyjson.Dumps(frame)))
		if err != nil {
			return false
		}
		m, _ := v.(map[string]any)
		if m == nil || !l.MeshLink.SendFrame(m) {
			l.alive.Store(false)
			return false
		}
		op, _ := frame.Get("op")
		mid, _ := frame.Get("msg_id")
		l.p.Event("link_tx", "peer", l.Peer, "op", op, "msg_id", mid)
		return true
	}
	data := []byte(pyjson.Dumps(frame) + "\n")
	select {
	case l.q <- data:
	default:
		l.p.Event("link_overflow", "peer", l.Peer)
		l.Close()
		return false
	}
	op, _ := frame.Get("op")
	mid, _ := frame.Get("msg_id")
	l.p.Event("link_tx", "peer", l.Peer, "op", op, "msg_id", mid)
	return true
}

// Flush waits up to timeout for the queue to drain.
func (l *Link) Flush(timeout time.Duration) {
	if l.Mesh {
		return
	}
	end := time.Now().Add(timeout)
	for l.Alive() && len(l.q) > 0 && time.Now().Before(end) {
		time.Sleep(20 * time.Millisecond)
	}
}

func (l *Link) writer() {
	conn := l.conn
	if conn == nil {
		l.Close()
		return
	}
	for {
		select {
		case <-l.done:
			return
		case data := <-l.q:
			_ = conn.SetWriteDeadline(time.Now().Add(l.sendTimeout))
			if _, err := conn.Write(data); err != nil {
				l.p.Event("link_send_failed", "peer", l.Peer, "error", pf.PyErrName(err))
				l.Close()
				return
			}
		}
	}
}

// Close marks the link dead and shuts its socket down both ways (the reader then sees EOF).
func (l *Link) Close() {
	if l == nil {
		return
	}
	l.alive.Store(false)
	if l.Mesh && l.MeshLink != nil {
		l.MeshLink.CloseWith("leaving")
		return
	}
	l.closeOnce.Do(func() {
		if l.done != nil {
			close(l.done)
		}
	})
	if conn := l.conn; conn != nil {
		shutdownBoth(conn)
	}
}

func shutdownBoth(c net.Conn) {
	if c == nil {
		return
	}
	type closer interface {
		CloseRead() error
		CloseWrite() error
	}
	if uc, ok := c.(closer); ok {
		_ = uc.CloseWrite()
		_ = uc.CloseRead()
		return
	}
	_ = c.Close()
}

// Take is one token of the link's rate bucket.
func (l *Link) Take() bool { return l.bucket.Take() }

// announce: false when the link didn't take it (in this build that ends the link too; the next one is announced on by
// itself): it is made again (annAgain).
func (p *Proxy) announce(l *Link, op string) bool {
	l.annMu.Lock()
	defer l.annMu.Unlock()
	if op == "announce" && l.told == "withdraw" && !p.harnessPresent() {
		return true // signed off since the caller looked, and this link knows
	}
	return p.announceLocked(l, op)
}

// annAgain is _ann_again: l couldn't be told; presenceTick tells it the state again.
func (p *Proxy) annAgain(l *Link, why string) {
	l.annDue.Store(true)
	if !l.annFailed.Swap(true) && l.Alive() { // said once, however often it is tried
		p.Event("announce_error", "peer", l.Peer, "error", why)
	}
}

// tellPresence is _tell_presence: tell l the cell's state as it is now, if it changed since that link was told (setPresent). Never under
// presenceMu: a slow link holds up only itself.
// False: it couldn't be told; presenceTick tries again.
func (p *Proxy) tellPresence(l *Link) (ok bool) {
	l.annMu.Lock()
	defer l.annMu.Unlock()
	if l.annDue.Swap(false) { // before the state is read: a change after that is due again
		defer func() {
			if r := recover(); r != nil {
				p.annAgain(l, "Exception")
				ok = false
			}
		}()
		op := "withdraw"
		if p.harnessPresent() {
			op = "announce"
		}
		if !p.announceLocked(l, op) {
			return false
		}
		l.annFailed.Store(false)
	}
	return true
}

func (p *Proxy) announceLocked(l *Link, op string) bool {
	p.mu.Lock()
	_, quiet := p.ways.quiet[l]
	self := p.ways.self
	p.mu.Unlock()
	if op == "announce" {
		if quiet { // a local cell has that name (hush)
			if l.told != "announce" {
				return true
			}
			op = "withdraw"
		}
	}
	l.told = op
	myAid, myID := p.meFor(l)
	caps := append(append([]string(nil), ProxyCaps...), DupRcptCap)
	if p.isPullOnly() {
		caps = append(caps, PullOnlyCap)
	}
	ann := pyjson.Obj{{"v", V}, {"kind", op}, {"aid", myAid}, {"name", p.Agent}, {"slot", "s1"}, {"launch", p.launch},
		{"epoch", 1}, {"seq", p.NextSeq()}, {"ttl", 600}, {"issued_at", nowMs()}, {"origin_proxy", myID},
		{"proxy_key", ""}, {"binding", nil}, {"kel_ref", nil}, {"caps", caps}}
	if self[0] != "" && !l.Mesh { // between two cells of one computer: which session of a mesh this cell is (sameCell)
		ann = append(ann, pyjson.KV{K: "mesh_cell", V: pyjson.Obj{{"id", self[0]}, {"aid", self[1]}}})
	}
	ok := l.Send(pyjson.Obj{{"v", V}, {"op", op}, {"ann", pyjson.Canonical(ann)}, {"sig", ""},
		{"hop", pyjson.Obj{{"ttl", 16}, {"count", 1}, {"path", []any{myID}}}}})
	if !ok {
		p.annAgain(l, "refused")
	}
	return ok
}

func (p *Proxy) addLink(peer string, c net.Conn, entry *RegEntry) {
	p.mu.Lock()
	if old := p.links[peer]; old != nil && old.Alive() {
		p.mu.Unlock()
		p.Event("link_refused", "peer", peer, "reason", "duplicate")
		c.Close()
		return
	}
	l := newLink(p, peer, c, entry)
	p.links[peer] = l
	p.mu.Unlock()
	p.Event("link_up", "peer", peer, "registry", entry != nil)
	if p.harnessPresent() {
		p.announce(l, "announce")
	}
	l.start()
}

// homeOK is F4: an agent is only believed on the link of its own home proxy (registry entry, or `homes`).
func (p *Proxy) homeOK(l *Link, name string, aid any) bool {
	if l.Mesh && l.Entry != nil {
		s, ok := aid.(string)
		if !ok || s != l.Entry.Aid || !NameRe.MatchString(name) {
			return false
		}
		p.mu.Lock()
		if l.Entry.Name == "" {
			l.Entry.Name = name
		}
		eq := l.Entry.Name == name
		p.mu.Unlock()
		return eq
	}
	if l.Entry != nil {
		s, ok := aid.(string)
		return l.Entry.Name == name && ok && l.Entry.Aid == s
	}
	h, ok := p.homes[name]
	return ok && h == l.Peer
}

func (p *Proxy) linkReader(l *Link) {
	conn := l.conn
	if conn != nil {
		var buf []byte
		chunk := make([]byte, 65536)
		for l.Alive() {
			n, err := conn.Read(chunk)
			if n > 0 {
				buf = append(buf, chunk[:n]...)
				for {
					i := bytes.IndexByte(buf, '\n')
					if i < 0 {
						break
					}
					raw := buf[:i]
					buf = buf[i+1:] // a reslice, no copy: each line is used before the next read
					p.oneFrame(l, raw)
				}
				if len(buf) > MaxLine {
					p.Event("drop", "reason", "too_big", "peer", l.Peer)
					break
				}
			}
			if err != nil {
				break
			}
		}
	}
	l.Close()
	if conn != nil {
		_ = conn.Close()
	}
	p.linkGone(l)
}

func (p *Proxy) linkGone(l *Link) {
	p.mu.Lock()
	if p.links[l.Peer] == l {
		delete(p.links, l.Peer)
	}
	dropped := p.dropLinkLocked(l)
	p.mu.Unlock()
	p.Event("link_down", "peer", l.Peer, "routes_dropped", len(dropped))
	p.afterLink(l, dropped)
	p.RequestSync()
}

// dropLinkLocked takes out what stood on a link that ended, a local or a mesh one: its routes, which are returned
// (name -> route), the announcement that waited on it, and that this cell keeps quiet there. p.mu held.
func (p *Proxy) dropLinkLocked(l *Link) map[string]*Route {
	dropped := map[string]*Route{}
	for a, r := range p.routes {
		if r.Link == l {
			if p.byName[r.Name] == a {
				delete(p.byName, r.Name)
			}
			delete(p.routes, a)
			dropped[r.Name] = r
		}
	}
	delete(p.ways.quiet, l) // the same link may come back (a relayed one that retired): it starts anew
	for k, w := range p.ways.waits {
		if w.link == l {
			delete(p.ways.waits, k)
		}
	}
	return dropped
}

// afterLink: a mesh announcement that waited for one of the names is taken first, so that what went out on l
// unconfirmed goes again over a current route; without one the dropped route counts (sweepLink).
func (p *Proxy) afterLink(l *Link, dropped map[string]*Route) {
	for n := range dropped {
		p.takeWaiting(n)
	}
	p.sweepLink(l, dropped)
}

func (p *Proxy) linkName(l *Link) string {
	if l.Entry != nil && l.Entry.Name != "" {
		return l.Entry.Name
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range p.routes {
		if r.Link == l || r.Origin == l.Peer {
			return r.Name
		}
	}
	return ""
}

func helloLine(id string) []byte {
	return []byte(pyjson.Dumps(pyjson.Obj{{"v", V}, {"op", "hello"}, {"proxy", id}}) + "\n")
}

func (p *Proxy) listen(ln *net.UnixListener) {
	accept := map[string]map[string]any{}
	for _, l := range confList(p.conf["links"]) {
		lm, _ := l.(map[string]any)
		if truthy(lm["accept"]) {
			if peer, ok := lm["peer"].(string); ok {
				accept[peer] = lm
			}
		}
	}
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go p.handshake(c, accept)
	}
}

func (p *Proxy) handshake(c *net.UnixConn, accept map[string]map[string]any) {
	pp, uid, err := pf.PeerCred(c)
	if err != nil {
		c.Close()
		return
	}
	if me, uerr := pfUid(); uerr != nil || !pf.PeerIsUs(c, uid, me) { // Windows: the peer's SID; fails closed when it can't be read
		p.Event("link_refused", "peer", nil, "reason", "foreign_uid", "uid", uid)
		c.Close()
		return
	}
	hello, ok, rerr := mirror.ReadLine(c, 5*time.Second, true)
	if rerr != nil { // the connection failed under us: closed without a word, as Python's OSError path does
		c.Close()
		return
	}
	if !ok || len(hello) == 0 {
		hello = []byte("{}")
	}
	h, _ := pyjson.Loads(hello)
	hm, isMap := h.(map[string]any)
	peer, peerOK := hm["proxy"].(string)
	if !isMap || hm["op"] != "hello" || !peerOK {
		p.Event("link_refused", "peer", nil, "reason", "no_hello")
		c.Close()
		return
	}
	var entry *RegEntry
	var why string
	if a, ok := accept[peer]; ok {
		ok, why = p.linkIdentityOK(a, peer, pp)
		if !ok {
			p.Event("link_refused", "peer", peer, "reason", why, "pid", pp)
			c.Close()
			return
		}
	} else if p.reg != nil {
		var unread bool
		entry, unread = p.reg.Read(peer)
		okE := entry != nil && entry.Pid == pp
		why = "pid_mismatch"
		if unread { // refused all the same (nothing says who this is); the peer dials again
			why = "entry_unread"
		} else if entry == nil {
			why = "not_registered"
		}
		if okE && !p.WantLink(entry.Aid) {
			p.flows.Poll(false) // the dialer may have seen a flows edit before us
			okE, why = p.WantLink(entry.Aid), "no_flow"
		}
		if !okE {
			p.Event("link_refused", "peer", peer, "reason", why, "pid", pp)
			c.Close()
			return
		}
	} else {
		p.Event("link_refused", "peer", peer, "reason", "not_configured", "pid", pp)
		c.Close()
		return
	}
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(helloLine(p.ID)); err != nil {
		c.Close()
		return
	}
	_ = c.SetWriteDeadline(time.Time{})
	p.addLink(peer, c, entry)
}

// linkIdentityOK: for --config links the link's identity is the config, not the hello.
func (p *Proxy) linkIdentityOK(entry map[string]any, peer string, pp int) (bool, string) {
	if ps, ok := entry["peer_sock"].(string); ok && ps != "" {
		b, err := os.ReadFile(ps + ".pid")
		if err != nil {
			return false, "pid_mismatch"
		}
		want, ok := pyjson.LoadsObject(b)
		if !ok {
			return false, "pid_mismatch"
		}
		wpid, ok1 := pyjson.IntOrBool(want["pid"])
		wst, ok2 := want["procStart"]
		if !ok1 || !ok2 {
			return false, "pid_mismatch"
		}
		st, err := pf.ProcStart(pp)
		if err != nil {
			return false, "pid_mismatch"
		}
		return int64(pp) == wpid && st == wst, "pid_mismatch"
	}
	if truthy(entry["stdio"]) {
		argv, err := pf.ProcArgv(pp)
		if err != nil {
			return false, "stdio_unverified"
		}
		ppid, err := pf.PPid(pp)
		if err != nil {
			return false, "stdio_unverified"
		}
		parentExe, err := pf.ExePath(ppid)
		if err != nil {
			return false, "stdio_unverified"
		}
		lp := ""
		for i := 0; i < len(argv)-1; i++ {
			if argv[i] == "--link-peer" {
				lp = argv[i+1]
				break
			}
		}
		if !inList("--stdio", argv) || lp != peer {
			return false, "stdio_wrong_peer"
		}
		exes := SSHDExes
		if v, present := entry["stdio_parent_exes"]; present {
			exes = nil // anything but a list of paths names no parent: denied (fails closed)
			l, _ := v.([]any)
			for _, x := range l {
				if s, ok := x.(string); ok {
					exes = append(exes, s)
				}
			}
		}
		for _, x := range exes {
			if Realpath(x) == parentExe {
				return true, ""
			}
		}
		return false, "stdio_wrong_parent"
	}
	return false, "not_configured"
}

// dial keeps one --config link to peer, over a unix socket (addr) or a command whose stdio is the link (cmd).
func (p *Proxy) dial(peer, addr string, cmd []string, delay float64) {
	time.Sleep(time.Duration(delay * float64(time.Second)))
	var proc *exec.Cmd
	for {
		p.mu.Lock()
		_, have := p.links[peer]
		p.mu.Unlock()
		if !have {
			if proc != nil {
				_ = proc.Process.Kill() // an exited one only answers an error (Go tracks it by pidfd)
			}
			proc = nil
			c, err := p.dialOnce(peer, addr, cmd, &proc)
			if err != nil {
				p.Event("dial_failed", "peer", peer, "error", dialErrName(err))
			} else {
				p.addLink(peer, c, nil)
			}
		}
		if len(cmd) > 0 {
			time.Sleep(2 * time.Second)
		} else {
			time.Sleep(500 * time.Millisecond)
		}
	}
}

type valueErr struct{ msg string }

func (e *valueErr) Error() string { return e.msg }

func dialErrName(err error) string {
	var ve *valueErr
	if errors.As(err, &ve) {
		return ve.msg
	}
	return pf.PyErrName(err)
}

func (p *Proxy) dialOnce(peer, addr string, cmd []string, procOut **exec.Cmd) (net.Conn, error) {
	var c net.Conn
	if len(cmd) > 0 {
		fds, err := pf.SocketpairUnix()
		if err != nil {
			return nil, err
		}
		ours := os.NewFile(uintptr(fds[0]), "link")
		theirs := os.NewFile(uintptr(fds[1]), "link-cmd")
		fc, err := net.FileConn(ours)
		ours.Close()
		if err != nil {
			theirs.Close()
			return nil, err
		}
		proc := p.spawnLinkCmd(cmd, theirs)
		theirs.Close()
		if proc == nil {
			fc.Close()
			return nil, errors.New("link command did not start")
		}
		*procOut = proc
		c = fc
	} else {
		uc, err := net.Dial("unix", addr)
		if err != nil {
			return nil, err
		}
		c = uc
	}
	if _, err := c.Write(helloLine(p.ID)); err != nil {
		c.Close()
		return nil, err
	}
	to := 5 * time.Second
	if len(cmd) > 0 {
		to = 15 * time.Second
	}
	line, ok, rerr := mirror.ReadLine(c, to, true)
	if rerr != nil {
		c.Close()
		return nil, rerr
	}
	if !ok || len(line) == 0 {
		line = []byte("{}")
	}
	h, err := pyjson.Loads(line)
	if err != nil {
		c.Close()
		return nil, &valueErr{"JSONDecodeError"}
	}
	hm, isMap := h.(map[string]any)
	if s, _ := hm["proxy"].(string); !isMap || s != peer {
		c.Close()
		return nil, errors.New("unexpected peer")
	}
	return c, nil
}

// dialEntry is one local-mode dial to a registered peer; the socket must belong to the registered pid.
func (p *Proxy) dialEntry(e *RegEntry) {
	defer func() {
		p.mu.Lock()
		delete(p.dialing, e.ProxyID)
		p.mu.Unlock()
	}()
	cn, err := net.DialTimeout("unix", e.Sock, 5*time.Second)
	if err != nil {
		p.Event("dial_failed", "peer", e.ProxyID, "error", pf.PyErrName(err))
		return
	}
	c := cn.(*net.UnixConn)
	pid, uid, err := pf.PeerCred(c)
	if err != nil {
		c.Close()
		p.Event("dial_failed", "peer", e.ProxyID, "error", pf.PyErrName(err))
		return
	}
	if me, uerr := pfUid(); uerr != nil || !pf.PeerIsUs(c, uid, me) { // Windows: the peer's SID; fails closed when it can't be read
		c.Close()
		p.Event("dial_refused", "peer", e.ProxyID, "reason", "foreign_uid", "uid", uid)
		return
	}
	if pid != e.Pid {
		c.Close()
		p.Event("dial_refused", "peer", e.ProxyID, "reason", "pid_mismatch", "pid", pid)
		return
	}
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(helloLine(p.ID)); err != nil {
		c.Close()
		p.Event("dial_failed", "peer", e.ProxyID, "error", pf.PyErrName(err))
		return
	}
	_ = c.SetWriteDeadline(time.Time{})
	line, ok, rerr := mirror.ReadLine(c, 5*time.Second, true)
	if rerr != nil {
		c.Close()
		p.Event("dial_failed", "peer", e.ProxyID, "error", pf.PyErrName(rerr))
		return
	}
	if !ok || len(line) == 0 {
		line = []byte("{}")
	}
	h, err := pyjson.Loads(line)
	if err != nil {
		c.Close()
		p.Event("dial_failed", "peer", e.ProxyID, "error", "JSONDecodeError")
		return
	}
	hm, isMap := h.(map[string]any)
	if s, _ := hm["proxy"].(string); !isMap || s != e.ProxyID {
		c.Close()
		p.Event("dial_failed", "peer", e.ProxyID, "error", "OSError")
		return
	}
	p.addLink(e.ProxyID, c, e)
}

// registryLoop is local-mode discovery: for each pair with a live flow, the lower id dials.
func (p *Proxy) registryLoop() {
	var lastKey *[2]int64
	lastFull := -1e18
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					p.Event("registry_error", "error", "Exception")
				}
			}()
			if !p.reg.CheckSelf() {
				return
			}
			key, now := p.reg.DirKey(), mono()
			sameKey := (key == nil && lastKey == nil) || (key != nil && lastKey != nil && *key == *lastKey)
			_, fullScanS := p.regScanCadence()
			if p.linksDirty.Load() || !sameKey || now-lastFull >= fullScanS {
				p.linksDirty.Store(false)
				lastKey, lastFull = key, now
				p.reconcileLinks(p.reg.Scan())
			}
		}()
		sleepDur, _ := p.regScanCadence()
		time.Sleep(sleepDur)
	}
}

// regScanCadence returns (scanSleep, fullScanSeconds). In idle mesh attach-mode
// under production timings with no active local Unix links, back off from 1s/5s
// to 5s/30s so 10 idle cells do not wake up 10x/s and re-parse all peer files every 5s.
func (p *Proxy) regScanCadence() (time.Duration, float64) {
	h := p.conf["harness"]
	if (h != MCPAttachHarness && h != AgyAttachHarness) || p.mesh == nil || DeliverySkewS != 60.0 || p.linksDirty.Load() {
		return time.Duration(RegScanS * float64(time.Second)), RegFullScanS
	}
	p.mu.Lock()
	busy := len(p.links) > 0 || len(p.dialing) > 0
	p.mu.Unlock()
	if busy {
		return time.Duration(RegScanS * float64(time.Second)), RegFullScanS
	}
	return 5 * time.Second, 30.0
}

func (p *Proxy) reconcileLinks(live map[string]*RegEntry) {
	now := mono()
	for id, e := range live {
		if !p.WantLink(e.Aid) {
			continue
		}
		p.mu.Lock()
		_, have := p.links[id]
		start := !have && !p.dialing[id] && p.ID < id
		if start {
			p.dialing[id] = true
		}
		p.mu.Unlock()
		if start {
			go p.dialEntry(e)
		}
	}
	p.mu.Lock()
	ls := make(map[string]*Link, len(p.links))
	for k, v := range p.links {
		ls[k] = v
	}
	p.mu.Unlock()
	for id, l := range ls {
		if l.Entry == nil || !l.Alive() || l.Mesh {
			continue
		}
		e := live[id]
		if e == nil || e.Pid != l.Entry.Pid {
			var unread bool
			e, unread = p.reg.Read(id)
			if unread && l.Entry.running() { // that says nothing about the peer: it is gone only when its process is
				e = l.Entry
			}
			if e == nil || e.Pid != l.Entry.Pid {
				p.Event("peer_gone", "peer", id)
				l.Close()
				continue
			}
		}
		if p.WantLink(l.Entry.Aid) {
			l.unwantedSince = -1
		} else if l.unwantedSince < 0 {
			l.unwantedSince = now
		} else if now-l.unwantedSince >= LinkLingerS {
			p.Event("link_unneeded", "peer", id)
			l.Close()
		}
	}
}

const linkProbeTimeout = 2 * time.Second

// bindListener binds the link socket. A leftover path is removed only if nobody answers on it and either it is
// the socket our previous run recorded (same inode, in the registry entry or the .pid file) or it is a verified
// stale AF_UNIX socket owned by us inside our private registry dir (not a symlink/reparse point or foreign file).
func (p *Proxy) bindListener() *net.UnixListener {
	ln, code, msg, err := p.bindListenerErr()
	if err != nil {
		crash(err)
	}
	if msg != "" {
		die(code, msg)
	}
	return ln
}

func (p *Proxy) bindListenerErr() (*net.UnixListener, int, string, error) {
	var path string
	var prevIno uint64
	if p.reg != nil {
		p.reg.EnsureDir()
		path, prevIno = p.reg.SockPath, p.reg.PreviousSockIno()
	} else {
		path, _ = p.conf["link_listen"].(string)
		if path == "" {
			path = DefaultLinkSock()
		}
		if b, err := os.ReadFile(path + ".pid"); err == nil {
			if m, ok := pyjson.LoadsObject(b); ok {
				if n, ok := pyjson.Int(m["sock_ino"]); ok {
					prevIno = uint64(n)
				}
			}
		}
	}
	if _, err := os.Lstat(path); err == nil {
		c, dialErr := net.DialTimeout("unix", path, linkProbeTimeout)
		if dialErr == nil {
			c.Close()
			return nil, ExitConfig, fmt.Sprintf(LiveListenerText, path), nil
		}
		same := false
		if fi, statErr := os.Stat(path); statErr == nil {
			same = prevIno != 0 && prevIno == pf.InoAt(path, fi)
		}
		switch {
		case same:
			if !pf.IsConnRefused(dialErr) && !errors.Is(dialErr, os.ErrNotExist) {
				return nil, 0, "", dialErr
			}
			_ = os.Remove(path)
		case pf.IsConnRefused(dialErr) && p.canRecoverStaleSock(path):
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, ExitConfig, fmt.Sprintf(NotOurSocketText, path), nil
			}
			p.Event("link_sock_leftover_removed")
		default:
			return nil, ExitConfig, fmt.Sprintf(NotOurSocketText, path), nil
		}
	}
	old := pf.Umask(0o077)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	pf.Umask(old)
	if err != nil {
		return nil, ExitConfig, fmt.Sprintf(CannotListenText, path, pf.StrError(err)), nil
	}
	ln.SetUnlinkOnClose(false)
	fi, _ := os.Stat(path)
	p.listenPath, p.listenIno = path, pf.InoAt(path, fi)
	if p.reg == nil {
		st, _ := pf.ProcStart(os.Getpid())
		ino, err := fsx.AtomicJSON(path+".pid", pyjson.Dumps(pyjson.Obj{{"pid", os.Getpid()}, {"procStart", st},
			{"sock_ino", p.listenIno}}))
		if err != nil {
			_ = ln.Close()
			_ = os.Remove(path)
			return nil, 0, "", err
		}
		p.pidfileIno = ino
	}
	return ln, 0, "", nil
}

// listenAgain: the island's folder is gone, and with it our name lock and link socket (CheckSelf): made again, with the
// rights and the checks of a start. An error: not possible now. The socket we listened on stays: nobody finds it.
func (p *Proxy) listenAgain() error {
	if _, err := os.Stat(p.reg.Base); err != nil { // not ours to make: systemd makes /run/user/<uid> with the next login
		return err
	}
	_, why := secureDirs(p.reg.Path, p.reg.Base)
	if why == "" {
		why = p.reg.lockName()
	}
	var ln *net.UnixListener
	if why == "" {
		var err error
		if ln, _, why, err = p.bindListenerErr(); err != nil {
			return err
		}
	}
	if why != "" { // a start would end here; this cell runs on without its entry
		p.reg.againAt += RegRefusedS
		fmt.Fprintf(os.Stderr, "ipc-proxy: %s\n", why)
		return os.ErrPermission
	}
	p.reg.sockIno = p.listenIno
	go p.listen(ln)
	return nil
}

// canRecoverStaleSock reports whether an unresponsive leftover at path is safe to remove: it must be a real
// AF_UNIX socket (never a symlink, junction, directory, or regular file) owned by the current user with private
// permissions/ACL, sitting directly inside our verified private registry directory. Fails closed on any error.
func (p *Proxy) canRecoverStaleSock(path string) bool {
	if p.reg == nil || p.reg.Path == "" {
		return false
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	absReg, err := filepath.Abs(p.reg.Path)
	if err != nil {
		return false
	}
	parent := filepath.Dir(absPath)
	if !within(absPath, absReg) || absPath == absReg || !within(parent, absReg) || !within(absReg, parent) {
		return false
	}
	dirFi, err := os.Lstat(absReg)
	if err != nil || dirFi.Mode()&os.ModeSymlink != 0 || !dirFi.IsDir() {
		return false
	}
	if pf.CheckSecureDir(dirFi, absReg) != "" {
		return false
	}
	return pf.IsOwnedPrivateUnixSocket(absPath)
}

// bindNoteSock binds the `from` socket of notices that belong to no peer (a reply to it is read and dropped).
// On Windows a pipe like a mirror's, at any path length: Claude Code there can't reach an AF_UNIX reply target.
func (p *Proxy) bindNoteSock() {
	if !p.usesMirrors() {
		return
	}
	if runtime.GOOS == "windows" {
		p.bindNotePipe()
		return
	}
	path := filepath.Join(p.sockdir, fmt.Sprintf("%d-%s.sock", os.Getpid(), TokenHex(4)))
	if len(path) > SockPathMax { // a mirror's kind of name: GuardIsolation made sure it fits
		if path = filepath.Join(p.sockdir, fmt.Sprintf("%d.sock", os.Getpid())); len(path) > SockPathMax {
			return
		}
	}
	old := pf.Umask(0o077)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	pf.Umask(old)
	if err != nil {
		return
	}
	ln.SetUnlinkOnClose(false)
	fi, err := os.Stat(path)
	if err != nil {
		return
	}
	p.mu.Lock()
	wasEmpty := p.noteSock == ""
	p.noteSock, p.noteIno = path, pf.InoAt(path, fi)
	if wasEmpty && path != "" {
		p.resetFlowsRetryLocked()
	}
	p.mu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			c.Close()
		}
	}()
}

// newNotePipe is a var so a test can make it fail.
var newNotePipe = mirror.NotePipe

// bindNotePipe is bindNoteSock on Windows. Without the pipe those notices can't be sent: the log says so.
func (p *Proxy) bindNotePipe() {
	path, drain, err := newNotePipe()
	if err != nil {
		p.Event("note_sock_failed", "error", err.Error())
		return
	}
	p.mu.Lock()
	if p.noteSock == "" {
		p.resetFlowsRetryLocked()
	}
	p.noteSock, p.noteIno = path, 0 // no file: nothing to remove at the end
	p.mu.Unlock()
	go func() {
		p.Event("note_sock_ended", "error", drain().Error()) // notices still go out, only replies aren't taken any more
	}()
}
