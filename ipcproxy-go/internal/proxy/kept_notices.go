package proxy

import "strings"

// Notices that found no session (KEPT_NOTICES_MAX and its neighbours): kept in memory until the session is back, the
// newest ones, for KeptNoticeS; with a session there, KeptNoticeTries failed tries, KeptNoticeRetryS apart.
const (
	KeptNoticesMax   = 50
	KeptNoticeS      = 3600.0
	KeptNoticeTries  = 3
	KeptNoticeRetryS = 5.0
	// KeptNoticesPerTick are written in one pass of the main loop: each may take a while, and the loop does more.
	KeptNoticesPerTick = 5
)

type keptNotice struct {
	to, text, nid string
	short         string // its short form (shortNotice), or ""
	at, next      float64
	tries         int
}

// sayFrom is _say_from: sayNow, and with no session to tell: kept until it is back (keptTick). While others still wait,
// it goes behind them. True: told, or kept. short: the notice's short form (shortNotice), where it has one. At a stop
// nothing is kept in memory, neither here nor by the endpoint of an attached chat: the next start tells it (unsent).
func (p *Proxy) sayFrom(target, text, nid string, short ...string) bool {
	if p.answerNoticeIf(nid[strings.LastIndexByte(nid, '-')+1:], text, false, true) {
		p.noteEnd(nid, true, "", "")
		return true
	}
	brief := ""
	if len(short) > 0 {
		brief = short[0]
	}
	leaving := p.leaving.Load() && p.unsent != nil
	p.mu.Lock()
	waiting := len(p.keptNotices) > 0
	p.mu.Unlock()
	if !waiting && !(leaving && p.noticesInMemory()) {
		info := &deliverInfo{}
		if p.sayNow(target, text, nid, brief, info, false) {
			p.noteEnd(nid, !p.noticesInMemory(), text, brief) // in memory it is told once the chat asks (statusRead)
			return true
		}
		if info.Uncertain {
			return false // it may be there
		}
		if !leaving && p.Harness() != nil {
			p.noteEnd(nid, false, text, brief)
			return false // there is a session that didn't take it: as before
		}
	}
	p.noteEnd(nid, false, text, brief)
	if leaving {
		p.Event("notice_kept", "name", target, "id", nid, "until", "start")
		return true
	}
	p.mu.Lock()
	p.keptNotices = append(p.keptNotices, &keptNotice{to: target, text: text, nid: nid, short: brief, at: mono()})
	var over []*keptNotice
	if n := len(p.keptNotices) - KeptNoticesMax; n > 0 {
		over = append(over, p.keptNotices[:n]...)
		p.keptNotices = append([]*keptNotice(nil), p.keptNotices[n:]...)
	}
	p.mu.Unlock()
	p.Event("notice_kept", "name", target, "id", nid)
	for _, n := range over {
		p.giveUp(n, "too_many")
	}
	return true
}

// giveUp is _give_up.
func (p *Proxy) giveUp(n *keptNotice, why string) {
	p.Event("notice_dropped", "name", n.to, "id", n.nid, "reason", why)
	p.unsent.owe(n.nid)
}

// tellKept is one try of keptTick: told, may be there all the same, or no session any more.
func (p *Proxy) tellKept(n *keptNotice) (told, unsure, gone bool) {
	defer func() {
		if r := recover(); r != nil {
			told, unsure, gone = false, false, false
			p.Event("notice_error", "name", n.to, "id", n.nid, "error", "Exception")
		}
	}()
	info := &deliverInfo{}
	told = p.sayNow(n.to, n.text, n.nid, n.short, info, true)
	return told, !told && info.Uncertain, !told && !info.Uncertain && p.Harness() == nil
}

// keptTick is kept_tick, from the main loop only: the kept notices, oldest first, once the session is back; one that
// is too old, or that the session didn't take in KeptNoticeTries tries, is dropped (said in the log). So is one that
// may have arrived: it is never written again. An error counts as a try that failed. At most KeptNoticesPerTick are
// written in one pass; the rest wait for the next ones.
func (p *Proxy) keptTick() {
	now, left := mono(), KeptNoticesPerTick
	for {
		p.mu.Lock()
		var n *keptNotice
		if len(p.keptNotices) > 0 {
			n = p.keptNotices[0]
		}
		p.mu.Unlock()
		if n == nil {
			return
		}
		why := ""
		if now-n.at > KeptNoticeS {
			why = "too_old"
		} else {
			if left == 0 || now < n.next || p.Harness() == nil {
				return
			}
			left--
			told, unsure, gone := p.tellKept(n)
			if gone {
				return // gone again: no try
			}
			if unsure {
				why = "uncertain"
			} else if !told {
				n.tries, n.next = n.tries+1, now+KeptNoticeRetryS
				if n.tries < KeptNoticeTries {
					return
				}
				why = "not_taken"
			}
		}
		p.mu.Lock()
		if len(p.keptNotices) > 0 && p.keptNotices[0] == n { // else it went as one too many
			p.keptNotices = p.keptNotices[1:]
		}
		p.mu.Unlock()
		if why == "uncertain" || why == "" && !p.noticesInMemory() {
			p.noteEnd(n.nid, true, "", "")
		}
		if why != "" {
			p.giveUp(n, why)
		}
	}
}
