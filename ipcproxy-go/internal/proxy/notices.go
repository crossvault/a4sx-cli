package proxy

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// FlushNotices sends pending widening notices, each from its own peer's mirror only; one flusher at a time.
func (p *Proxy) FlushNotices() {
	p.flushAgain.Store(true)
	for p.flushAgain.Load() && p.flushMu.TryLock() {
		func() {
			defer p.flushMu.Unlock()
			p.flushLocked()
		}()
	}
}

func (p *Proxy) flushLocked() {
	p.flushAgain.Store(false)
	p.mu.Lock()
	live := p.liveKeys
	pending := append([]pendingNotice(nil), p.pending...)
	p.mu.Unlock()
	var done []pendingNotice
	for _, it := range pending {
		if !live[it.key] {
			done = append(done, it)
			p.Event("notice_dropped", "nid", it.nid, "reason", "flow_gone")
			continue
		}
		if it.aid == "*" {
			p.mu.Lock()
			var targets []string
			for a := range p.routes {
				if a != p.Aid && !p.wildNotice[wildKey{it.key, a}] {
					targets = append(targets, a)
				}
			}
			p.mu.Unlock()
			for _, a := range targets {
				if p.widenNotice(a, it.direction, it.nid+"-"+pySlice(a, 1, 9)) { // an aid a peer announced: any length
					p.mu.Lock()
					p.wildNotice[wildKey{it.key, a}] = true
					p.mu.Unlock()
				}
			}
			continue
		}
		if p.widenNotice(it.aid, it.direction, it.nid) {
			done = append(done, it)
		}
	}
	if len(done) > 0 {
		p.mu.Lock()
		isDone := func(x pendingNotice) bool {
			for _, d := range done {
				if d == x {
					return true
				}
			}
			return false
		}
		var keep []pendingNotice
		for _, x := range p.pending {
			if !isDone(x) {
				keep = append(keep, x)
			}
		}
		p.pending = keep
		goneKeys := map[string]bool{}
		for _, d := range done {
			goneKeys[d.key] = true
		}
		for k := range p.wildNotice {
			if goneKeys[k.key] {
				delete(p.wildNotice, k)
			}
		}
		p.mu.Unlock()
	}
}

func (p *Proxy) widenNotice(aid, direction, nid string) bool {
	p.mu.Lock()
	var name string
	if r := p.routes[aid]; r != nil {
		name = r.Name
	}
	var m *Mirror
	if name != "" {
		m = p.mirrors[name]
	}
	p.mu.Unlock()
	sock := ""
	if p.usesMirrors() {
		if m == nil {
			return false
		}
		sock = m.Sock
	} else if name == "" || !p.WantMirror(name) {
		return false
	}
	text := fmt.Sprintf(NewPeerNoticeText, name, direction, Marker(nid))
	if p.Deliver(name+" (proxy notice)", sock, "prompting", text, nid, deliverOpts{notice: true}) {
		p.Event("widening_notice", "name", name, "nid", nid)
		return true
	}
	return false
}

// launcherNotices (#2080): the launcher's notices for the session, one JSON line {key, text} each from its pipe,
// handed on to the harness as ipc-proxy notices (at most LauncherNoticesMax, each cleaned and capped).
func (p *Proxy) launcherNotices(fd int) {
	pf.CloseOnExec(fd) // no mirror or link command inherits it (Python's subprocess closes it for them)
	f := os.NewFile(uintptr(fd), "launcher-notices")
	if f == nil {
		return
	}
	q := make(chan [2]string, LauncherNoticesMax)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for item := range q {
			p.launcherNotice(item[0], item[1])
		}
	}()
	defer func() {
		close(q)
		<-done
	}()
	defer f.Close()
	var buf []byte
	n := 0
	chunk := make([]byte, 4096)
	for n < LauncherNoticesMax {
		k, err := f.Read(chunk)
		if k > 0 {
			buf = append(buf, chunk[:k]...)
			for n < LauncherNoticesMax {
				i := bytes.IndexByte(buf, '\n')
				if i < 0 {
					break
				}
				line := buf[:i]
				buf = buf[i+1:] // a reslice, no copy: each line is used before the next read
				d, ok := pyjson.LoadsObject(line)
				if !ok {
					continue
				}
				text, ok := d["text"].(string)
				if !ok {
					continue
				}
				n++
				var tb strings.Builder
				for i, r := range []rune(text) {
					if i >= LauncherNoticeMax {
						break
					}
					if isPrintable(r) || r == '\n' {
						tb.WriteRune(r)
					} else {
						tb.WriteRune('\ufffd')
					}
				}
				var kb strings.Builder
				keyRaw := pyStrOrEmpty(d["key"])
				for i, r := range []rune(keyRaw) {
					if i >= 64 {
						break
					}
					if isAlnum(r) || r == '-' || r == '_' || r == '.' {
						kb.WriteRune(r)
					}
				}
				key := kb.String()
				if key == "" {
					key = "launcher"
				}
				q <- [2]string{key, tb.String()}
			}
			if len(buf) > 8192 {
				buf = buf[len(buf)-8192:]
			}
		}
		if err != nil || k == 0 {
			return
		}
	}
}

// pyStrOrEmpty is str(d.get("key") or "").
func pyStrOrEmpty(v any) string {
	if !truthy(v) {
		return ""
	}
	return pyStr(v)
}

func (p *Proxy) launcherNotice(key, text string) {
	end := mono() + LauncherNoticeWaitS
	for {
		if p.harnessPresent() && (p.noteSock != "" || !p.usesMirrors()) {
			nid := "launch-" + ULID()
			if p.Deliver(LauncherNoticeLabel, p.noteSock, "prompting", NoticePrefix+text+"\n[a4sx msg "+Marker(nid)+"]",
				nid, deliverOpts{notice: true}) {
				p.Event("launcher_notice", "key", key, "nid", nid)
				return
			}
		}
		if mono() >= end {
			p.Event("launcher_notice_dropped", "key", key)
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}
