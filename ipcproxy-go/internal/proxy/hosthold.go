package proxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// held is one message held for the agent host's decision.
type held struct {
	id, mid, name string
	link          *Link
	fr            map[string]any
	mode, text    string
	where         any
	label         string
	t, until      float64
	at            int64
	ent           *rcptEnt
	nid           string
	handed        bool
}

// HostHold is `run --host-control-fd N` (AHP MVP, #2129): an agent host controls delivery itself, one message at
// a time; every peer message that passed the gate is held here until the host says deliver or decline.
type HostHold struct {
	p       *Proxy
	held    *OMap[string, *held]
	mu      sync.Mutex
	wlock   sync.Mutex
	closed  bool
	stopped bool
	conn    *net.UnixConn
}

// NewHostHold checks the inherited fd (one end of a unix stream socket pair) and takes it over.
func NewHostHold(p *Proxy, fd int) *HostHold {
	if why := pf.CheckUnixStreamFd(fd); why != "" {
		die(ExitConfig, why)
	}
	pf.CloseOnExec(fd) // nothing this proxy starts (mirrors) gets it
	f := os.NewFile(uintptr(fd), "host-control")
	c, err := net.FileConn(f)
	f.Close()
	if err != nil {
		die(ExitConfig, "--host-control-fd: "+pf.StrError(err))
	}
	return &HostHold{p: p, held: NewOMap[string, *held](), conn: c.(*net.UnixConn)}
}

func (h *HostHold) start() { go h.reader() }

// send pushes one compact JSON line to the host; a host that doesn't read within HostCtlSendS ends the channel.
func (h *HostHold) send(obj pyjson.Obj) bool {
	data := []byte(pyjson.Compact(obj) + "\n")
	h.wlock.Lock()
	defer h.wlock.Unlock()
	if h.closed {
		return false
	}
	_ = h.conn.SetWriteDeadline(time.Now().Add(time.Duration(HostCtlSendS * float64(time.Second))))
	if _, err := h.conn.Write(data); err != nil {
		h.closeLocked("send:" + pf.PyErrName(err))
		return false
	}
	return true
}

func (h *HostHold) closeLocked(why string) {
	if !h.closed {
		h.closed = true
		h.mu.Lock()
		n := h.held.Len()
		h.mu.Unlock()
		h.p.Event("host_control_closed", "why", why, "held", n)
		_ = h.conn.Close()
	}
}

func (h *HostHold) isClosed() bool {
	h.wlock.Lock()
	defer h.wlock.Unlock()
	return h.closed
}

func (h *HostHold) reader() {
	var buf []byte
	chunk := make([]byte, 65536)
	for {
		n, err := h.conn.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			for {
				i := bytes.IndexByte(buf, '\n')
				if i < 0 {
					break
				}
				line := buf[:i]
				buf = buf[i+1:]
				if len(line) > HostCtlLineMax {
					h.wlock.Lock()
					h.closeLocked("line_too_long")
					h.wlock.Unlock()
					return
				}
				if len(bytes.TrimSpace(line)) > 0 {
					h.send(h.request(line))
				}
			}
			if len(buf) > HostCtlLineMax {
				h.wlock.Lock()
				h.closeLocked("line_too_long")
				h.wlock.Unlock()
				return
			}
		}
		if err != nil {
			why := "eof"
			if !errors.Is(err, io.EOF) {
				why = pf.PyErrName(err)
			}
			h.wlock.Lock()
			h.closeLocked(why)
			h.wlock.Unlock()
			return
		}
	}
}

func (h *HostHold) request(line []byte) (ans pyjson.Obj) {
	var echo pyjson.Obj
	defer func() { // never a dead reader, never an answer the host can't match to its request
		if r := recover(); r != nil {
			h.p.Event("host_request_error", "error", "Exception")
			ans = append(append(pyjson.Obj{}, echo...), pyjson.KV{K: "ok", V: false}, pyjson.KV{K: "err", V: "internal"})
		}
	}()
	req, ok := pyjson.LoadsObject(line)
	if !ok {
		return pyjson.Obj{{"ok", false}, {"err", "bad_request"}}
	}
	var opV any
	if s, ok := req["op"].(string); ok {
		opV = s
	}
	echo = pyjson.Obj{{"op", opV}}
	if rid, ok := pyjson.Int(req["rid"]); ok {
		echo = append(echo, pyjson.KV{K: "rid", V: rid})
	} else if s, ok := req["rid"].(string); ok && len([]rune(s)) <= 64 {
		echo = append(echo, pyjson.KV{K: "rid", V: s})
	}
	return h.dispatch(req, echo)
}

func (h *HostHold) dispatch(req map[string]any, echo pyjson.Obj) pyjson.Obj {
	out := func(kv ...pyjson.KV) pyjson.Obj { return append(append(pyjson.Obj{}, echo...), kv...) }
	op, _ := req["op"].(string)
	switch op {
	case "ping":
		return out(pyjson.KV{K: "ok", V: true})
	case "list":
		return out(pyjson.KV{K: "ok", V: true}, pyjson.KV{K: "held", V: h.items()})
	case "deliver", "decline":
		hid, ok := req["id"].(string)
		if !ok || !HostHoldID.MatchString(hid) {
			return out(pyjson.KV{K: "ok", V: false}, pyjson.KV{K: "err", V: "bad_request"})
		}
		var err string
		if op == "deliver" {
			err = h.deliver(hid)
		} else {
			err = h.decline(hid)
		}
		if err != "" {
			return out(pyjson.KV{K: "ok", V: false}, pyjson.KV{K: "err", V: err})
		}
		return out(pyjson.KV{K: "ok", V: true})
	}
	return out(pyjson.KV{K: "ok", V: false}, pyjson.KV{K: "err", V: "bad_request"})
}

func (h *HostHold) item(x *held) pyjson.Obj {
	return pyjson.Obj{{"id", x.id}, {"from", x.name}, {"where", x.where}, {"mode", x.mode}, {"at", x.at}, {"text", x.text}}
}

func (h *HostHold) items() []any {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := []any{}
	h.held.Each(func(_ string, x *held) { out = append(out, h.item(x)) })
	return out
}

// Refusal is why one more message can't be held (a nack reason), or "".
func (h *HostHold) Refusal() string {
	if h.isClosed() {
		return "offline"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopped {
		return "offline"
	}
	if h.held.Len() >= HostHoldMax {
		return "rate_limited"
	}
	return ""
}

// Hold keeps the message here (on_msg, after every check passed); a nack reason when it can't be held. onHeld (#3183)
// runs once the message is stored: from then on it is with the hold (a local error after it is after hand-over).
func (h *HostHold) Hold(l *Link, fr map[string]any, name, mid, mode, text, where string, onHeld ...func()) string {
	now := mono()
	var whereV any
	if where != "" {
		whereV = where
	}
	// M4 (mesh): the label is sender_label (a mesh peer's "where"), and `exp` caps `until` (the msg's delivery time
	// limit plus DELIVERY_SKEW_S); an island link has neither, as here.
	until := now + HostHoldTTLS
	if expMs, hasExp := h.p.msgExpiry(l, fr); hasExp {
		rem := float64(expMs-nowMs())/1000.0 + DeliverySkewS
		if rem < HostHoldTTLS {
			until = now + rem
		}
	}
	x := &held{id: "h_" + TokenHex(8), mid: mid, name: name, link: l, fr: fr, mode: mode, text: text, where: whereV,
		label: senderLabel(name, l), t: now, until: until, at: time.Now().Unix(), nid: ccproto.UUID4()}
	if pyjson.IsTrue(fr["rcpt"]) && echoStr(mid) != "" {
		x.ent = &rcptEnt{mid: mid, link: l, name: name, t: x.t, said: map[string]bool{}}
	}
	if h.isClosed() {
		return "offline"
	}
	h.mu.Lock()
	if h.stopped {
		h.mu.Unlock()
		return "offline"
	}
	if h.held.Len() >= HostHoldMax {
		h.mu.Unlock()
		return "rate_limited"
	}
	h.held.Set(x.id, x)
	h.mu.Unlock()
	for _, f := range onHeld {
		f()
	}
	h.p.Event("host_held", "msg_id", mid, "from_name", name, "hid", x.id)
	h.say(x, "held", "host")
	h.send(append(pyjson.Obj{{"ev", "held"}}, h.item(x)...))
	return ""
}

func (h *HostHold) say(x *held, status, detail string) {
	if x.ent != nil {
		h.p.sendRcpt(x.ent, status, detail)
	} else {
		h.p.outcome("in", x.name, x.link.Peer, x.mid, status, detail)
	}
}

func (h *HostHold) take(hid string) *held {
	h.mu.Lock()
	defer h.mu.Unlock()
	x, _ := h.held.Pop(hid)
	return x
}

func (h *HostHold) putBack(x *held) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopped {
		return false
	}
	h.held.Set(x.id, x)
	h.held.MoveToFront(x.id)
	return true
}

func (h *HostHold) back(x *held) {
	if !h.putBack(x) {
		h.gone(x, "expired", "expired", "host_stop")
	}
}

func (h *HostHold) gone(x *held, status, why, detail string) {
	h.p.Event("host_"+why, "msg_id", x.mid, "from_name", x.name, "hid", x.id)
	h.say(x, status, detail)
	h.send(pyjson.Obj{{"ev", "gone"}, {"id", x.id}, {"why", why}})
}

// sameSender: the sender is still who it was when the message came in (its name, its link, its mirror).
func (h *HostHold) sameSender(x *held, m *Mirror) bool {
	p := h.p
	src, _ := x.fr["from"].(map[string]any)
	aid, ok := src["aid"].(string)
	if !ok || !x.link.Alive() {
		return false
	}
	p.mu.Lock()
	rt := p.routes[aid]
	okR := p.byName[x.name] == aid && rt != nil && rt.Name == x.name && rt.Origin == x.link.Peer
	p.mu.Unlock()
	if !okR {
		return false
	}
	return m == nil || m.Aid == aid
}

// allowedNow: the receiver's check again at delivery time (M4: the access-rules check for a mesh peer joins it).
func (h *HostHold) allowedNow(x *held) bool {
	h.p.flows.Poll(false)
	src, _ := x.fr["from"].(map[string]any)
	aid, _ := src["aid"].(string)
	if gm := h.p.grantsMesh(aid); gm != nil { // no budget is checked again: its reply was counted when it came in
		me, _ := h.p.meFor(x.link)
		if h.p.flows.Denied(Who{Aid: aid, Name: x.name}, Who{Aid: me, Name: h.p.Agent}) {
			return false
		}
		_, _, why := h.p.grantsInbound(gm, x.link, x.fr)
		return why == ""
	}
	f := h.p.Flow(x.name, h.p.Agent)
	return f == "direct" || f == "reply"
}

func (h *HostHold) deliver(hid string) (code string) {
	x := h.take(hid)
	if x == nil {
		return "unknown"
	}
	x.handed = false
	defer func() {
		if r := recover(); r != nil {
			if !x.handed {
				h.back(x)
			}
			panic(r)
		}
	}()
	return h.deliverInner(hid, x)
}

func (h *HostHold) deliverInner(hid string, x *held) string {
	p, name := h.p, x.name
	if mono() >= x.until {
		h.gone(x, "expired", "expired", "host")
		return "expired"
	}
	if !h.sameSender(x, nil) || !h.allowedNow(x) {
		h.gone(x, "refused", "refused", "")
		return "refused"
	}
	if p.Harness() == nil {
		h.back(x)
		return "offline"
	}
	var m *Mirror
	mirrorSock := ""
	if p.usesMirrors() {
		m = p.EnsureMirror(name)
		if m == nil {
			h.back(x)
			return "no_mirror"
		}
		mirrorSock = m.Sock
	}
	if !h.sameSender(x, m) {
		if p.usesMirrors() && !p.WantMirror(name) {
			p.DropMirror(name)
		}
		h.gone(x, "refused", "refused", "")
		return "refused"
	}
	if mono() >= x.until {
		h.gone(x, "expired", "expired", "host")
		return "expired"
	}
	if x.ent != nil {
		p.trackNativeIn(x.nid, x.ent)
	}
	info := &deliverInfo{}
	x.handed = true
	ok := func() (ok bool) {
		defer func() {
			if r := recover(); r != nil {
				p.Event("host_deliver_error", "msg_id", x.mid, "error", "Exception")
				ok = false
			}
		}()
		return p.Deliver(x.label, mirrorSock, x.mode, x.text, x.mid, deliverOpts{nativeID: x.nid, info: info})
	}()
	if !ok && info.Uncertain {
		p.Event("host_uncertain", "msg_id", x.mid, "from_name", name, "hid", hid)
		h.send(pyjson.Obj{{"ev", "gone"}, {"id", hid}, {"why", "uncertain"}})
		return "uncertain"
	}
	if !ok && info.BadFrame {
		p.mu.Lock()
		p.nativeIn.Pop(x.nid)
		p.mu.Unlock()
		p.Event("host_bad_frame", "msg_id", x.mid, "from_name", name, "hid", hid)
		if x.ent != nil {
			h.say(x, "dropped", "bad_frame")
		} else {
			p.badMsg(x.link, x.fr)
		}
		h.send(pyjson.Obj{{"ev", "gone"}, {"id", hid}, {"why", "bad_frame"}})
		return "bad_frame"
	}
	if !ok {
		p.mu.Lock()
		p.nativeIn.Pop(x.nid)
		p.mu.Unlock()
		x.handed = false
		h.back(x)
		return "harness_unreachable"
	}
	p.openWindow(name, p.Agent)
	p.Event("host_delivered", "msg_id", x.mid, "from_name", name, "hid", hid)
	h.say(x, "released", "")
	h.send(pyjson.Obj{{"ev", "gone"}, {"id", hid}, {"why", "delivered"}})
	if p.usesMirrors() && !p.WantMirror(name) {
		p.DropMirror(name)
	}
	return ""
}

func (h *HostHold) decline(hid string) string {
	x := h.take(hid)
	if x == nil {
		return "unknown"
	}
	h.p.Event("host_declined", "msg_id", x.mid, "from_name", x.name, "hid", hid)
	h.say(x, "denied", "")
	h.send(pyjson.Obj{{"ev", "gone"}, {"id", hid}, {"why", "declined"}})
	return ""
}

// Tick expires what nobody decided on within HostHoldTTLS (the sender is told).
func (h *HostHold) Tick() {
	now := mono()
	var gone []*held
	h.mu.Lock()
	for _, k := range h.held.Keys() {
		if x, _ := h.held.Get(k); now >= x.until {
			h.held.Pop(k)
			gone = append(gone, x)
		}
	}
	h.mu.Unlock()
	for _, x := range gone {
		h.p.Event("host_expired", "msg_id", x.mid, "from_name", x.name, "hid", x.id)
		h.say(x, "expired", "host")
		h.send(pyjson.Obj{{"ev", "gone"}, {"id", x.id}, {"why", "expired"}})
	}
}

// ExpireAll: at shutdown whatever is still held expires undelivered.
func (h *HostHold) ExpireAll() {
	// the lock with a timeout (Python: acquire(timeout=2.0)); a TryLock loop, so nothing is left waiting on it
	end := time.Now().Add(2 * time.Second)
	for !h.mu.TryLock() {
		if time.Now().After(end) {
			h.p.Event("host_expire_skipped")
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.stopped = true
	gone := h.held.Values()
	h.held = NewOMap[string, *held]()
	h.mu.Unlock()
	for _, x := range gone {
		func() {
			defer func() { _ = recover() }()
			h.say(x, "expired", "host_stop")
			h.send(pyjson.Obj{{"ev", "gone"}, {"id", x.id}, {"why", "expired"}})
		}()
	}
}
