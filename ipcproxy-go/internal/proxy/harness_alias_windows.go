//go:build windows

package proxy

import (
	"path/filepath"
	"strconv"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccpipe"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// winHarnessAlias is cli/ipc_proxy.py's _win_alias tuple:
// (child pid, its recorded start, Windows' start FILETIME when verified).
type winHarnessAlias struct {
	pid      int
	recStart string
	winStart string
}

type winAliasMatch struct {
	rec   map[string]any
	alias winHarnessAlias
}

// liveRecStartMatches matches cli/ipc_proxy.py Proxy._live on Windows: Claude Code records procStartFt
// (which may be a FILETIME or .NET ticks, as a string or integer), falling back to procStart.
func liveRecStartMatches(r map[string]any, actual string) bool {
	return ccpipe.StartMatches(ccpipe.RecStart(r), actual)
}

// winAliasLive matches cli/ipc_proxy.py Proxy._win_alias_live: Windows still reports the exact same
// creation FILETIME for the cached child PID (never a cross-encoding comparison after the alias is made).
func winAliasLive(a *winHarnessAlias) bool {
	if a == nil || a.pid <= 0 || a.winStart == "" {
		return false
	}
	st, err := pf.ProcStart(a.pid)
	return err == nil && st == a.winStart
}

// winBelow matches cli/ipc_proxy.py Proxy._win_below: live session records descending from top,
// taking Windows' start time both before and after the descendant walk so a PID reused in between
// is never accepted. unread: the record of top or of a process below it can't be read just now.
func (p *Proxy) winBelow(top int) (out []winAliasMatch, unread bool) {
	if top <= 0 {
		return nil, false
	}
	recs, pids := p.records("", true)
	for _, pid := range pids {
		if pf.IsSelfOrDescendant(pid, top) {
			return nil, true
		}
	}
	for _, r := range recs {
		pid, ok := recPid(r)
		if !ok || pid <= 0 {
			continue
		}
		recStart := ccpipe.RecStart(r)
		winStart, err := pf.ProcStart(pid)
		if err != nil || winStart == "" || !ccpipe.StartMatches(recStart, winStart) {
			continue // the "before" read must match the very process the record names
		}
		a := winHarnessAlias{pid: pid, recStart: recStart, winStart: winStart}
		if pf.IsSelfOrDescendant(pid, top) && winAliasLive(&a) {
			out = append(out, winAliasMatch{rec: r, alias: a})
		}
	}
	return out, false
}

// winHarnessChild matches cli/ipc_proxy.py Proxy._win_harness_child: when --harness-pid is a Windows
// .cmd wrapper shim (e.g. npm's claude.cmd), resolve the unique live session record below it.
func (p *Proxy) winHarnessChild() map[string]any {
	if p.harnessPid <= 0 {
		return nil
	}
	p.mu.Lock()
	alias := p.winAlias
	p.mu.Unlock()
	if alias != nil && winAliasLive(alias) {
		r := p.record(filepath.Join(p.sessions, strconv.Itoa(alias.pid)+".json"))
		if p.liveRec(r) {
			if rpid, ok := recPid(r); ok && rpid == alias.pid && ccpipe.RecStart(r) == alias.recStart {
				return r
			}
		}
	}
	below, unread := p.winBelow(p.harnessPid)
	if unread {
		return nil // can't tell which one it is: none now, the next look reads again
	}
	p.mu.Lock()
	if len(below) == 1 {
		a := below[0].alias
		p.winAlias = &a
		p.mu.Unlock()
		return below[0].rec
	}
	p.winAlias = nil
	p.mu.Unlock()
	return nil
}
