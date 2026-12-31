package agyplugin

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// RestoredFile is <attachDir>/restored.json: "restored" marks written when an Antigravity host
// comes back after a restart/reboot and adopts the one remembered agy-attach binding nobody holds.
//
// A restored mark records (host_pid, proc_start, session_id, instance_id, seq). It lets the cell's
// ipc-proxy start and push into exactly that remembered conversation. It NEVER gives tools an
// identity: tool binding (resolveHostBinding / the proxy's identify) still needs the conversation's
// own SessionStart/PreInvocation or a manual attach. The record is per conversation so a later
// per-conversation capability could hang off it. Written only under attach.lock; sessions.json
// stays untouched so older builds keep reading it unchanged.
const RestoredFile = "restored.json"

// RestoredReason is the reason stored with a restored mark (same word manual attach uses).
const RestoredReason = "restart"

// RestoredMark is one restored mark.
type RestoredMark struct {
	HostPID   int
	ProcStart string
	SessionID string
	IID       string
	Seq       int64
}

func readRestoredMarks(dir string) []RestoredMark {
	doc := readAttachJSON(filepath.Join(dir, RestoredFile))
	list, _ := doc["marks"].([]any)
	var out []RestoredMark
	for _, x := range list {
		m, _ := x.(map[string]any)
		if m == nil {
			continue
		}
		pid, okP := pyjson.Int(m["host_pid"])
		_, bP := m["host_pid"].(bool)
		start, okSt := m["proc_start"].(string)
		sid, okSID := m["session_id"].(string)
		iid, okIID := m["instance_id"].(string)
		seq, _ := pyjson.Int(m["seq"])
		if bP || !okP || pid <= 0 || !okSt || start == "" || !okSID || !agyattach.ConvIDRe.MatchString(sid) || !okIID || !iidRe.MatchString(iid) {
			continue
		}
		out = append(out, RestoredMark{HostPID: int(pid), ProcStart: start, SessionID: sid, IID: iid, Seq: seq})
	}
	return out
}

func writeRestoredMarks(dir string, marks []RestoredMark) bool {
	list := make([]any, 0, len(marks))
	for _, m := range marks {
		list = append(list, pyjson.Obj{
			{K: "host_pid", V: m.HostPID}, {K: "proc_start", V: m.ProcStart}, {K: "session_id", V: m.SessionID},
			{K: "instance_id", V: m.IID}, {K: "seq", V: m.Seq}, {K: "reason", V: RestoredReason},
			{K: "at", V: time.Now().UTC().Format("2006-01-02T15:04:05Z")},
		})
	}
	path := filepath.Join(dir, RestoredFile)
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := fmt.Sprintf("%s.%s.tmp", path, hex.EncodeToString(rnd[:]))
	return fsx.WritePrivateReplace(tmp, path, pyjson.Compact(pyjson.Obj{{K: "v", V: 1}, {K: "marks", V: list}})) == nil
}

// restoredMarkValid: the mark's host is live and its conversation is still the latest agy-attach
// binding of its cell with comes_back_after_restart == true.
func restoredMarkValid(m RestoredMark, binds map[string]any) bool {
	if !procLive(m.HostPID, m.ProcStart) {
		return false
	}
	sid, bd := latestAgyComesBackBinding(binds, m.IID)
	return bd != nil && sid == m.SessionID
}

// latestAgyComesBackBinding returns the latest bound conversation of iid when that binding is an
// agy-attach binding with comes_back_after_restart == true (strict bool).
func latestAgyComesBackBinding(binds map[string]any, iid string) (string, map[string]any) {
	sid := latestBoundSID(binds, iid)
	if sid == "" {
		return "", nil
	}
	sm, _ := binds["sessions"].(map[string]any)
	bd, _ := sm[sid].(map[string]any)
	if bd == nil || strField(bd, "harness") != "agy-attach" {
		return "", nil
	}
	if cb, ok := bd["comes_back_after_restart"].(bool); !ok || !cb {
		return "", nil
	}
	return sid, bd
}

// RestoredBindingsForHost returns all valid restored marks for host (deduplicated by cell IID).
// These are for proxy start/push only and never make a tool call bound.
func RestoredBindingsForHost(dir string, host HostIdentity) []RestoredMark {
	if !host.Valid() || strings.TrimSpace(dir) == "" {
		return nil
	}
	binds := readAttachJSON(filepath.Join(dir, "bindings.json"))
	byIID := map[string]RestoredMark{}
	marks := readRestoredMarks(dir)
	for _, m := range marks {
		if m.HostPID != host.PID || m.ProcStart != host.Start || !restoredMarkValid(m, binds) {
			continue
		}
		if prev, ok := byIID[m.IID]; !ok || m.Seq > prev.Seq {
			byIID[m.IID] = m
		}
	}
	out := make([]RestoredMark, 0, len(byIID))
	for _, m := range byIID {
		out = append(out, m)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && (out[j].Seq < out[j-1].Seq || (out[j].Seq == out[j-1].Seq && out[j].IID < out[j-1].IID)); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// RestoredBindingForHost returns this host's newest valid restored mark (conversation + cell), if any.
// It is for proxy start/push only and never makes a tool call bound.
func RestoredBindingForHost(dir string, host HostIdentity) (string, string, bool) {
	marks := RestoredBindingsForHost(dir, host)
	if len(marks) == 0 {
		return "", "", false
	}
	best := marks[len(marks)-1]
	return best.SessionID, best.IID, true
}

// AdoptOrphanedAgyBindings writes restored marks for host for ALL qualifying agy-attach cells:
// latest binding has comes_back_after_restart == true, not already bound on host, no other live
// host holds it (registration or restored mark), and `mesh cell stop` did not stop it.
// Idempotent for cells host already holds. Runs under attach.lock. Never writes sessions.json or
// bindings.json, never gives tools an identity.
func AdoptOrphanedAgyBindings(attachDir string, host HostIdentity) ([]RestoredMark, error) {
	if !host.Valid() || strings.TrimSpace(attachDir) == "" {
		return nil, nil
	}
	var hostMarks []RestoredMark
	var errOut error
	locked := withAttachLock(attachDir, func() {
		_, regs := readSessionsDoc(attachDir)
		binds := readAttachJSON(filepath.Join(attachDir, "bindings.json"))
		hostBoundIIDs := map[string]bool{}
		for _, hb := range resolveHostBindingsFrom(regs, binds, host) {
			if iid := strField(hb.bd, "instance_id"); iid != "" {
				hostBoundIIDs[iid] = true
			}
		}
		marks := readRestoredMarks(attachDir)
		keep := make([]RestoredMark, 0, len(marks)+2)
		heldByMark := map[string]bool{}
		for _, m := range marks {
			if !restoredMarkValid(m, binds) {
				continue // dead host or outdated conversation: drop
			}
			if m.HostPID == host.PID && m.ProcStart == host.Start {
				hostMarks = append(hostMarks, m)
			}
			heldByMark[m.IID] = true
			keep = append(keep, m)
		}
		sm, _ := binds["sessions"].(map[string]any)
		seen := map[string]bool{}
		var cands []RestoredMark
		for _, v := range sm {
			bd, _ := v.(map[string]any)
			c := strField(bd, "instance_id")
			if bd == nil || !iidRe.MatchString(c) || seen[c] {
				continue
			}
			seen[c] = true
			if hostBoundIIDs[c] || heldByMark[c] {
				continue
			}
			sid, lbd := latestAgyComesBackBinding(binds, c)
			if lbd == nil || ccattach.StoppedInDir(attachDir, c) || otherLiveHostHoldsCell(regs, binds, host, c) {
				continue
			}
			seq, _ := pyjson.Int(lbd["seq"])
			cands = append(cands, RestoredMark{HostPID: host.PID, ProcStart: host.Start, SessionID: sid, IID: c, Seq: seq})
		}
		if len(cands) == 0 {
			return
		}
		for i := 1; i < len(cands); i++ {
			for j := i; j > 0 && (cands[j].Seq < cands[j-1].Seq || (cands[j].Seq == cands[j-1].Seq && cands[j].IID < cands[j-1].IID)); j-- {
				cands[j], cands[j-1] = cands[j-1], cands[j]
			}
		}
		keep = append(keep, cands...)
		if writeRestoredMarks(attachDir, keep) {
			hostMarks = append(hostMarks, cands...)
		} else {
			errOut = errors.New("write_restored_failed")
		}
	})
	if !locked {
		return nil, errors.New("attach_lock_busy")
	}
	if errOut != nil {
		return nil, errOut
	}
	return hostMarks, nil
}

// AdoptOrphanedAgyBinding adopts orphaned comes-back agy-attach bindings for host and returns
// whether at least one mark is held by host along with its cell IID.
func AdoptOrphanedAgyBinding(attachDir string, host HostIdentity) (adopted bool, iid string, err error) {
	marks, err := AdoptOrphanedAgyBindings(attachDir, host)
	if err != nil || len(marks) == 0 {
		return false, "", err
	}
	return true, marks[0].IID, nil
}

// withAttachLock runs fn while holding <dir>/attach.lock (same lock discipline as mutateSessions).
func withAttachLock(dir string, fn func()) bool {
	f, err := pf.OpenNoFollow(filepath.Join(dir, "attach.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return false
	}
	defer f.Close()
	for deadline := time.Now().Add(attachLockWait); ; time.Sleep(attachLockInterval) {
		if err := pf.LockNB(f.Fd()); err == nil {
			break
		} else if !errors.Is(err, pf.ErrLocked) || time.Now().After(deadline) {
			return false
		}
	}
	fn()
	return true
}
