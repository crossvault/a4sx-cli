package agyplugin

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	MaxHookStdinBytes  = 256 * 1024
	MaxAttachFileSize  = 1 << 20
	MaxSessionRegs     = 256
	attachLockWait     = 5 * time.Second
	attachLockInterval = 50 * time.Millisecond
	EnvHostPID         = "A4SX_AGY_HOST_PID"
	EnvHostStart       = "A4SX_AGY_HOST_START"
	EnvAgyVersion      = "A4SX_AGY_VERSION"
	MinHookAgyVersion  = "2.39.0"
	maxAncestorWalk    = 16
)

// StartProxyFunc starts a down attached Antigravity cell's ipc-proxy detached under attachDir.
// Defaults to a clean no-op; cmd/a4sx/plugin.go wires attachcmd.StartForHookAgy.
var StartProxyFunc = func(attachDir, iid string) {}

// isWindows gates Windows-only agy-attach workarounds (overridable in tests).
var isWindows = func() bool { return runtime.GOOS == "windows" }

// ErrCellAlreadyBound is returned when another live host already holds an active binding to the cell.
var ErrCellAlreadyBound = errors.New("cell_already_bound")

// ErrNoBoundConversation is returned when no conversation is bound to the cell in bindings.json.
var ErrNoBoundConversation = errors.New("no_bound_conversation")

// Process-inspection probes for ancestor verification (overridable in agyplugin tests via export_test.go).
var (
	agyHostGetPPid   = os.Getppid
	agyHostPPid      = pf.PPid
	agyHostExePath   = pf.ExePath
	agyHostProcStart = pf.ProcStart
)

// Per-OS exact basename allowlists for Antigravity host processes (N1).
// Linux matching is case-sensitive; Windows and macOS match lowercased basenames.
var (
	agyHostExeWindows = map[string]bool{
		"antigravity.exe":                   true,
		"language_server.exe":               true,
		"language_server_windows_x64.exe":   true,
		"language_server_windows_arm64.exe": true,
	}
	agyHostExeDarwin = map[string]bool{
		"antigravity":                 true,
		"language_server":             true,
		"language_server_macos_arm":   true,
		"language_server_macos_arm64": true,
		"language_server_macos_x64":   true,
	}
	agyHostExeLinux = map[string]bool{
		"antigravity":                 true,
		"language_server":             true,
		"language_server_linux_x64":   true,
		"language_server_linux_arm64": true,
		"language_server_linux_arm":   true,
	}
)

// HostIdentity identifies the live host process (pid + OS proc_start).
type HostIdentity struct {
	PID   int
	Start string
}

func (h HostIdentity) Valid() bool {
	return h.PID > 0 && h.Start != "" && (runtime.GOOS != "windows" || h.Start != "0")
}
func (h HostIdentity) Header() string { return strconv.Itoa(h.PID) + ":" + h.Start }

// ResolveHost resolves the verified Antigravity host ancestor (pid + OS proc_start).
// NEVER reads untrusted env vars or CLI flags and NEVER falls back to os.Getppid().
func ResolveHost() HostIdentity {
	h, _ := ResolveVerifiedAgyHost()
	return h
}

// ResolveVerifiedAgyHost resolves (host_pid, proc_start) ONLY by walking the real OS ancestor
// chain and matching an exact OS-specific allowlisted Antigravity host executable basename,
// verifying ProcStart(pid) BEFORE and AFTER ExePath(pid) to guard against PID reuse.
// NEVER reads untrusted env vars and NEVER falls back to os.Getppid().
func ResolveVerifiedAgyHost() (HostIdentity, bool) {
	return findVerifiedAgyAncestorHost(agyHostGetPPid())
}

func isAgyHostExe(exePath string) bool {
	return isAgyHostExeForOS(runtime.GOOS, exePath)
}

func isAgyHostExeForOS(goos, exePath string) bool {
	if strings.TrimSpace(exePath) == "" {
		return false
	}
	switch goos {
	case "windows":
		norm := strings.ReplaceAll(exePath, `\`, "/")
		return agyHostExeWindows[strings.ToLower(filepath.Base(norm))]
	case "darwin":
		return agyHostExeDarwin[strings.ToLower(filepath.Base(exePath))]
	default:
		// Linux and other Unix OSes: case-sensitive exact basename match.
		return agyHostExeLinux[filepath.Base(exePath)]
	}
}

func findVerifiedAgyAncestorHost(startPID int) (HostIdentity, bool) {
	cur := startPID
	seen := map[int]bool{}
	for hop := 0; hop < maxAncestorWalk && cur > 1 && !seen[cur]; hop++ {
		seen[cur] = true
		start1, err1 := agyHostProcStart(cur)
		if err1 == nil && start1 != "" && (runtime.GOOS != "windows" || start1 != "0") {
			if exe, err := agyHostExePath(cur); err == nil && isAgyHostExe(exe) {
				start2, err2 := agyHostProcStart(cur)
				if err2 == nil && start2 == start1 {
					h := HostIdentity{PID: cur, Start: start1}
					if h.Valid() {
						return h, true
					}
				}
				// PID exited or was reused between start1 and start2; do not trust this hop.
				break
			}
		}
		pp, err := agyHostPPid(cur)
		if err != nil || pp <= 1 || pp == cur {
			break
		}
		cur = pp
	}
	return HostIdentity{}, false
}

// VersionMeetsMin compares dot-separated semver strings (major.minor.patch).
// Empty version passes (unversioned host); malformed or below min returns false.
func VersionMeetsMin(ver, minVer string) bool {
	v := strings.TrimSpace(strings.TrimPrefix(ver, "v"))
	if v == "" {
		return true
	}
	parse := func(s string) ([3]int, bool) {
		var out [3]int
		s, _, _ = strings.Cut(s, "-")
		parts := strings.Split(s, ".")
		if len(parts) < 2 || len(parts) > 3 {
			return out, false
		}
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 {
				return out, false
			}
			out[i] = n
		}
		return out, true
	}
	got, ok1 := parse(v)
	want, ok2 := parse(minVer)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if got[i] != want[i] {
			return got[i] > want[i]
		}
	}
	return true
}

// ReadHookPayload reads a bounded (<= 256 KiB) JSON object from r; invalid input returns nil.
func ReadHookPayload(r io.Reader) map[string]any {
	if r != nil {
		if raw, err := io.ReadAll(io.LimitReader(r, MaxHookStdinBytes+1)); err == nil && len(raw) > 0 && len(raw) <= MaxHookStdinBytes {
			obj, _ := pyjson.LoadsObject(raw)
			return obj
		}
	}
	return nil
}

func extractSessionID(payload map[string]any) string {
	for _, k := range []string{"session_id", "conversation_id", "sessionId", "conversationId"} {
		if s := strField(payload, k); agyattach.ConvIDRe.MatchString(s) {
			return s
		}
	}
	return ""
}

func isSubagentPayload(payload map[string]any, sid string) bool {
	if sid == "" || payload == nil {
		return false
	}
	for _, k := range []string{"rootConversationId", "root_conversation_id", "rootSessionId", "root_session_id"} {
		if root := strField(payload, k); root != "" && root != sid {
			return true
		}
	}
	return false
}

// RegisterSession atomically registers or updates (host_pid, proc_start, session_id, seq, fork)
// in <attachDir>/sessions.json under attach.lock using the exact same lock/format as RunSessionStart.
// NEVER writes bindings.json.
func RegisterSession(attachDir string, host HostIdentity, sid, cwd, source string, isFork bool) bool {
	_, ok := RegisterSessionWithUndo(attachDir, host, sid, cwd, source, isFork)
	return ok
}

// registerSessionIfAbsent atomically registers (host, sid) in sessions.json ONLY if no registration
// for that exact (host_pid, proc_start, session_id) already exists under attach.lock.
// Used by RunPreInvocation so a concurrent PreInvocation can never overwrite a SessionStart(fork)
// registration's fork=true flag or seq.
func registerSessionIfAbsent(attachDir string, host HostIdentity, sid, cwd, source string, isFork bool) bool {
	if !agyattach.ConvIDRe.MatchString(sid) || !host.Valid() || strings.TrimSpace(attachDir) == "" || pf.MkdirAllPrivate(attachDir) != nil {
		return false
	}
	if source == "" {
		source = "invocation"
	}
	return mutateSessions(attachDir, func(sess map[string]any, regs []sessionReg) (int64, []any, bool) {
		for _, r := range regs {
			if r.pid == host.PID && r.start == host.Start && r.sid == sid {
				return 0, nil, false
			}
		}
		binds := readAttachJSON(filepath.Join(attachDir, "bindings.json"))
		if sm, okSM := binds["sessions"].(map[string]any); okSM {
			if bd, okBD := sm[sid].(map[string]any); okBD {
				if iid := strField(bd, "instance_id"); iid != "" && otherLiveHostHoldsCell(regs, binds, host, iid) {
					return 0, nil, false
				}
			}
		}
		nextSeq := computeNextSeq(sess, regs, binds)
		live, keep := map[HostIdentity]bool{host: true}, make([]any, 0, len(regs)+1)
		for _, r := range regs {
			k := HostIdentity{r.pid, r.start}
			if _, seen := live[k]; !seen {
				live[k] = procLive(r.pid, r.start)
			}
			if live[k] {
				keep = append(keep, r.record)
			}
		}
		keep = append(keep, map[string]any{
			"host_pid": host.PID, "proc_start": host.Start, "session_id": sid,
			"source": source, "fork": isFork, "seq": nextSeq, "cwd": cwd,
			"harness": "agy-attach",
			"at":      time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		})
		if len(keep) > MaxSessionRegs {
			keep = keep[len(keep)-MaxSessionRegs:]
		}
		return nextSeq, keep, true
	})
}

// RegisterSessionWithUndo registers a host session in <attachDir>/sessions.json and returns an undo
// function that removes that exact registration (and restores any displaced record for the same
// host+session_id) if the caller's attach fails.
func RegisterSessionWithUndo(attachDir string, host HostIdentity, sid, cwd, source string, isFork bool) (func(), bool) {
	if !agyattach.ConvIDRe.MatchString(sid) || !host.Valid() || strings.TrimSpace(attachDir) == "" || pf.MkdirAllPrivate(attachDir) != nil {
		return nil, false
	}
	if source == "" {
		source = "startup"
	}
	var writtenSeq int64
	var displaced map[string]any
	ok := mutateSessions(attachDir, func(sess map[string]any, regs []sessionReg) (int64, []any, bool) {
		binds := readAttachJSON(filepath.Join(attachDir, "bindings.json"))
		// B1: refuse hook/session registration if sid's bound cell is already held by another live host.
		if sm, okSM := binds["sessions"].(map[string]any); okSM {
			if bd, okBD := sm[sid].(map[string]any); okBD {
				if iid := strField(bd, "instance_id"); iid != "" && otherLiveHostHoldsCell(regs, binds, host, iid) {
					return 0, nil, false
				}
			}
		}
		nextSeq := computeNextSeq(sess, regs, binds)
		writtenSeq = nextSeq
		displaced = nil
		live, keep := map[HostIdentity]bool{host: true}, make([]any, 0, len(regs)+1)
		for _, r := range regs {
			if r.pid == host.PID && r.start == host.Start && r.sid == sid {
				displaced = r.record
				continue
			}
			k := HostIdentity{r.pid, r.start}
			if _, seen := live[k]; !seen {
				live[k] = procLive(r.pid, r.start)
			}
			if live[k] {
				keep = append(keep, r.record)
			}
		}
		keep = append(keep, map[string]any{
			"host_pid": host.PID, "proc_start": host.Start, "session_id": sid,
			"source": source, "fork": isFork, "seq": nextSeq, "cwd": cwd,
			"harness": "agy-attach",
			"at":      time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		})
		if len(keep) > MaxSessionRegs {
			keep = keep[len(keep)-MaxSessionRegs:]
		}
		return nextSeq, keep, true
	})
	if !ok {
		return nil, false
	}
	undo := func() {
		mutateSessions(attachDir, func(sess map[string]any, regs []sessionReg) (int64, []any, bool) {
			keep, removed := make([]any, 0, len(regs)), false
			for _, r := range regs {
				if r.pid == host.PID && r.start == host.Start && r.sid == sid && r.seq == writtenSeq {
					removed = true
					if displaced != nil {
						keep = append(keep, displaced)
					}
				} else {
					keep = append(keep, r.record)
				}
			}
			seq, _ := pyjson.Int(sess["seq"])
			if _, b := sess["seq"].(bool); b {
				seq = 0
			}
			return seq, keep, removed
		})
	}
	return undo, true
}

// RegisterSessionForLatestBoundWithUndo atomically re-reads the latest bound conversation for iid
// from bindings.json, verifies no OTHER live host holds iid, and registers host in sessions.json,
// all inside a single attach.lock critical section.
func RegisterSessionForLatestBoundWithUndo(attachDir string, host HostIdentity, iid, cwd, source string) (string, func(), error) {
	if !host.Valid() || strings.TrimSpace(attachDir) == "" || iid == "" || pf.MkdirAllPrivate(attachDir) != nil {
		return "", nil, errors.New("invalid_attach_args")
	}
	if source == "" {
		source = "attach"
	}
	var chosenSID string
	var writtenSeq int64
	var displaced map[string]any
	var errOut error
	ok := mutateSessions(attachDir, func(sess map[string]any, regs []sessionReg) (int64, []any, bool) {
		binds := readAttachJSON(filepath.Join(attachDir, "bindings.json"))
		sid := latestBoundSID(binds, iid)
		if sid == "" {
			errOut = ErrNoBoundConversation
			return 0, nil, false
		}
		if otherLiveHostHoldsCell(regs, binds, host, iid) {
			errOut = ErrCellAlreadyBound
			return 0, nil, false
		}
		chosenSID = sid
		nextSeq := computeNextSeq(sess, regs, binds)
		writtenSeq = nextSeq
		displaced = nil
		live, keep := map[HostIdentity]bool{host: true}, make([]any, 0, len(regs)+1)
		for _, r := range regs {
			if r.pid == host.PID && r.start == host.Start && r.sid == sid {
				displaced = r.record
				continue
			}
			k := HostIdentity{r.pid, r.start}
			if _, seen := live[k]; !seen {
				live[k] = procLive(r.pid, r.start)
			}
			if live[k] {
				keep = append(keep, r.record)
			}
		}
		keep = append(keep, map[string]any{
			"host_pid": host.PID, "proc_start": host.Start, "session_id": sid,
			"source": source, "fork": false, "seq": nextSeq, "cwd": cwd,
			"harness": "agy-attach",
			"at":      time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		})
		if len(keep) > MaxSessionRegs {
			keep = keep[len(keep)-MaxSessionRegs:]
		}
		return nextSeq, keep, true
	})
	if errOut != nil {
		return "", nil, errOut
	}
	if !ok {
		return "", nil, errors.New("register_session_failed")
	}
	undo := func() {
		mutateSessions(attachDir, func(sess map[string]any, regs []sessionReg) (int64, []any, bool) {
			keep, removed := make([]any, 0, len(regs)), false
			for _, r := range regs {
				if r.pid == host.PID && r.start == host.Start && r.sid == chosenSID && r.seq == writtenSeq {
					removed = true
					if displaced != nil {
						keep = append(keep, displaced)
					}
				} else {
					keep = append(keep, r.record)
				}
			}
			seq, _ := pyjson.Int(sess["seq"])
			if _, b := sess["seq"].(bool); b {
				seq = 0
			}
			return seq, keep, removed
		})
	}
	return chosenSID, undo, nil
}

// RegisterSessionForExplicitBindWithUndo atomically checks under attach.lock whether another live
// host currently holds iid. If held and !force, returns ErrCellAlreadyBound without mutating
// sessions.json. If force is true and another live host held iid, sets moved=true, evicts the
// other host's binding registration for iid/sid, and registers host.
func RegisterSessionForExplicitBindWithUndo(attachDir string, host HostIdentity, iid, sid, cwd, source string, force bool) (bool, func(), error) {
	if !agyattach.ConvIDRe.MatchString(sid) || !host.Valid() || strings.TrimSpace(attachDir) == "" || iid == "" || pf.MkdirAllPrivate(attachDir) != nil {
		return false, nil, errors.New("invalid_attach_args")
	}
	if source == "" {
		source = "attach"
	}
	var writtenSeq int64
	var displaced []map[string]any
	var moved bool
	var errOut error
	ok := mutateSessions(attachDir, func(sess map[string]any, regs []sessionReg) (int64, []any, bool) {
		binds := readAttachJSON(filepath.Join(attachDir, "bindings.json"))
		heldByOther := otherLiveHostHoldsCell(regs, binds, host, iid)
		if heldByOther && !force {
			errOut = ErrCellAlreadyBound
			return 0, nil, false
		}
		moved = heldByOther && force
		nextSeq := computeNextSeq(sess, regs, binds)
		writtenSeq = nextSeq
		displaced = nil
		sm, _ := binds["sessions"].(map[string]any)
		live, keep := map[HostIdentity]bool{host: true}, make([]any, 0, len(regs)+1)
		for _, r := range regs {
			if r.pid == host.PID && r.start == host.Start && r.sid == sid {
				displaced = append(displaced, r.record)
				continue
			}
			if moved && (r.pid != host.PID || r.start != host.Start) {
				if r.sid == sid {
					displaced = append(displaced, r.record)
					continue
				}
				if bd, okBD := sm[r.sid].(map[string]any); okBD && strField(bd, "instance_id") == iid {
					displaced = append(displaced, r.record)
					continue
				}
			}
			k := HostIdentity{r.pid, r.start}
			if _, seen := live[k]; !seen {
				live[k] = procLive(r.pid, r.start)
			}
			if live[k] {
				keep = append(keep, r.record)
			}
		}
		keep = append(keep, map[string]any{
			"host_pid": host.PID, "proc_start": host.Start, "session_id": sid,
			"source": source, "fork": false, "seq": nextSeq, "cwd": cwd,
			"harness": "agy-attach",
			"at":      time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		})
		if len(keep) > MaxSessionRegs {
			keep = keep[len(keep)-MaxSessionRegs:]
		}
		return nextSeq, keep, true
	})
	if errOut != nil {
		return false, nil, errOut
	}
	if !ok {
		return false, nil, errors.New("register_session_failed")
	}
	undo := func() {
		mutateSessions(attachDir, func(sess map[string]any, regs []sessionReg) (int64, []any, bool) {
			keep, removed := make([]any, 0, len(regs)+len(displaced)), false
			for _, r := range regs {
				if r.pid == host.PID && r.start == host.Start && r.sid == sid && r.seq == writtenSeq {
					removed = true
				} else {
					keep = append(keep, r.record)
				}
			}
			if removed {
				for _, d := range displaced {
					keep = append(keep, d)
				}
			}
			seq, _ := pyjson.Int(sess["seq"])
			if _, b := sess["seq"].(bool); b {
				seq = 0
			}
			return seq, keep, removed
		})
	}
	return moved, undo, nil
}

func latestBoundSID(binds map[string]any, iid string) string {
	sm, _ := binds["sessions"].(map[string]any)
	var bestSID string
	var bestSeq int64 = -1
	for k, v := range sm {
		if !agyattach.ConvIDRe.MatchString(k) {
			continue
		}
		bd, _ := v.(map[string]any)
		if bd == nil || strField(bd, "instance_id") != iid {
			continue
		}
		bseq, okSeq := pyjson.Int(bd["seq"])
		_, isBool := bd["seq"].(bool)
		if isBool || !okSeq {
			continue
		}
		if bseq > bestSeq || (bseq == bestSeq && k > bestSID) {
			bestSeq, bestSID = bseq, k
		}
	}
	return bestSID
}

func otherLiveHostHoldsCell(regs []sessionReg, binds map[string]any, caller HostIdentity, iid string) bool {
	sm, _ := binds["sessions"].(map[string]any)
	if len(sm) == 0 {
		return false
	}
	// Group newest registration per (host, sid) for hosts other than caller, since one
	// Antigravity host may hold multiple bound conversations simultaneously.
	type hostSID struct {
		host HostIdentity
		sid  string
	}
	newest := map[hostSID]sessionReg{}
	for _, r := range regs {
		hk := HostIdentity{PID: r.pid, Start: r.start}
		if hk == caller {
			continue
		}
		k := hostSID{host: hk, sid: r.sid}
		if prev, ok := newest[k]; !ok || r.seq > prev.seq {
			newest[k] = r
		}
	}
	live := map[HostIdentity]bool{}
	for k, r := range newest {
		bd, active := isActiveSessionBinding(binds, r)
		if !active || strField(bd, "instance_id") != iid {
			continue
		}
		isLive, checked := live[k.host]
		if !checked {
			isLive = procLive(k.host.PID, k.host.Start)
			live[k.host] = isLive
		}
		if isLive {
			return true
		}
	}
	return false
}

// RunSessionStart atomically registers/updates (host_pid, proc_start, session_id, seq, fork)
// in <attach_dir>/sessions.json under attach.lock when version-gated (§41.J.4, §41.I.3).
// NEVER writes bindings.json.
func RunSessionStart(attachDir string, host HostIdentity, stdin io.Reader) int {
	return RunSessionStartWithOutput(attachDir, host, stdin, io.Discard)
}

// RunSessionStartWithOutput runs SessionStart and writes any one-shot forgotten-cell notice to stdout.
func RunSessionStartWithOutput(attachDir string, host HostIdentity, stdin io.Reader, stdout io.Writer) int {
	defer func() { _ = recover() }()
	payload := ReadHookPayload(stdin)
	ver := strField(payload, "antigravity_version")
	if ver == "" {
		ver = os.Getenv(EnvAgyVersion)
	}
	if !VersionMeetsMin(ver, MinHookAgyVersion) {
		return 0
	}
	sid := extractSessionID(payload)
	if sid == "" || isSubagentPayload(payload, sid) || !host.Valid() || strings.TrimSpace(attachDir) == "" || pf.MkdirAllPrivate(attachDir) != nil {
		return 0
	}
	source := strField(payload, "source")
	if source == "" {
		source = "startup"
	}
	isFork := source == "fork"
	if fb, ok := payload["fork"].(bool); ok {
		isFork = fb
	}
	_ = RegisterSession(attachDir, host, sid, strField(payload, "cwd"), source, isFork)
	if bd, bound := resolveSessionBinding(attachDir, host, sid); bound {
		if iid := strField(bd, "instance_id"); iid != "" && StartProxyFunc != nil {
			// §41.J.1: when a non-agy proxy already runs for this cell, MUST attach to it and
			// fall back to pull; never replace another harness's live proxy. Replace this cell's
			// own stale agy-attach proxy under the same conditions as attach.
			if cellProxyNeedsStart(attachDir, iid, host) {
				StartProxyFunc(attachDir, iid)
			}
		}
	} else if notice, ok := ccattach.ConsumeForgottenNotice(attachDir, sid); ok && stdout != nil {
		_, _ = io.WriteString(stdout, notice+"\n")
	}
	return 0
}

// EnvAgyConversationID is set by Antigravity in hook processes (PreInvocation) to the conversation id.
const EnvAgyConversationID = "ANTIGRAVITY_CONVERSATION_ID"

// RunPreInvocation handles Antigravity's PreInvocation hook, which fires before every invocation —
// also when an existing chat is woken by `agentapi send-message`, where no SessionStart fires. It
// registers (host, conversation) exactly like SessionStart, so a woken restored chat becomes bound by
// its own event (read/reply then work) and its proxy is ensured. Fast path: (host, conversation)
// already has a registration in sessions.json (keeps its fork flag and seq without overwriting).
// Writes nothing to stdout. NEVER writes bindings.json.
func RunPreInvocation(attachDir string, host HostIdentity, stdin io.Reader) int {
	defer func() { _ = recover() }()
	payload := ReadHookPayload(stdin)
	ver := strField(payload, "antigravity_version")
	if ver == "" {
		ver = os.Getenv(EnvAgyVersion)
	}
	if !VersionMeetsMin(ver, MinHookAgyVersion) {
		return 0
	}
	sid := extractSessionID(payload)
	if sid == "" {
		if s := os.Getenv(EnvAgyConversationID); agyattach.ConvIDRe.MatchString(s) {
			sid = s
		}
	}
	// A subagent turn fires PreInvocation with conversationId != rootConversationId (in any casing):
	// never let it register or replace the parent chat's registration.
	if sid == "" || isSubagentPayload(payload, sid) || !host.Valid() || strings.TrimSpace(attachDir) == "" {
		return 0
	}
	if reg := hostSessionReg(attachDir, host, sid); reg == nil {
		if pf.MkdirAllPrivate(attachDir) != nil {
			return 0
		}
		source := strField(payload, "source")
		if source == "" {
			source = "invocation"
		}
		isFork := source == "fork"
		if fb, ok := payload["fork"].(bool); ok {
			isFork = fb
		}
		_ = registerSessionIfAbsent(attachDir, host, sid, strField(payload, "cwd"), source, isFork)
	}
	if bd, bound := resolveSessionBinding(attachDir, host, sid); bound {
		if iid := strField(bd, "instance_id"); iid != "" && StartProxyFunc != nil {
			if !ccattach.StoppedInDir(attachDir, iid) && cellProxyNeedsStart(attachDir, iid, host) {
				StartProxyFunc(attachDir, iid)
			}
		}
	}
	return 0
}

// RunSessionEnd atomically removes ONLY the matching (host_pid, proc_start, session_id)
// from <attach_dir>/sessions.json under attach.lock. NEVER writes bindings.json.
func RunSessionEnd(attachDir string, host HostIdentity, stdin io.Reader) int {
	defer func() { _ = recover() }()
	sid := extractSessionID(ReadHookPayload(stdin))
	if sid == "" || !host.Valid() || strings.TrimSpace(attachDir) == "" {
		return 0
	}
	if _, err := os.Lstat(filepath.Join(attachDir, "sessions.json")); err != nil {
		return 0
	}
	mutateSessions(attachDir, func(sess map[string]any, regs []sessionReg) (int64, []any, bool) {
		keep, removed := make([]any, 0, len(regs)), false
		for _, r := range regs {
			if r.pid == host.PID && r.start == host.Start && r.sid == sid {
				removed = true
			} else {
				keep = append(keep, r.record)
			}
		}
		seq, _ := pyjson.Int(sess["seq"])
		if _, b := sess["seq"].(bool); b {
			seq = 0
		}
		return seq, keep, removed
	})
	return 0
}

type sessionReg struct {
	pid        int
	start, sid string
	seq        int64
	fork       bool
	record     map[string]any
}

func readAttachJSON(path string) map[string]any {
	f, err := openReadOnlyNoFollowNonBlock(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Mode().IsRegular() {
		if raw, err := io.ReadAll(io.LimitReader(f, MaxAttachFileSize+1)); err == nil && len(raw) <= MaxAttachFileSize {
			m, _ := pyjson.LoadsObject(raw)
			return m
		}
	}
	return nil
}

func readSessionsDoc(dir string) (map[string]any, []sessionReg) {
	s := readAttachJSON(filepath.Join(dir, "sessions.json"))
	list, _ := s["regs"].([]any)
	var out []sessionReg
	for _, x := range list {
		r, _ := x.(map[string]any)
		pid, okP := pyjson.Int(r["host_pid"])
		start, okSt := r["proc_start"].(string)
		sid, okID := r["session_id"].(string)
		seq, okQ := pyjson.Int(r["seq"])
		if _, bP := r["host_pid"].(bool); r != nil && !bP && okP && okSt && okID && okQ {
			if _, bQ := r["seq"].(bool); !bQ {
				fk, _ := r["fork"].(bool)
				out = append(out, sessionReg{pid: int(pid), start: start, sid: sid, seq: seq, fork: fk, record: r})
			}
		}
	}
	return s, out
}

func computeNextSeq(sess map[string]any, regs []sessionReg, binds map[string]any) int64 {
	var hi int64
	bump := func(v any) {
		if s, ok := pyjson.Int(v); ok && s > hi {
			hi = s
		}
	}
	bump(sess["seq"])
	bump(binds["seq"])
	for _, r := range regs {
		bump(r.seq)
	}
	if sm, ok := binds["sessions"].(map[string]any); ok {
		for _, v := range sm {
			if bd, ok := v.(map[string]any); ok {
				bump(bd["seq"])
			}
		}
	}
	return hi + 1
}

func mutateSessions(dir string, fn func(map[string]any, []sessionReg) (int64, []any, bool)) bool {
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
	sess, regs := readSessionsDoc(dir)
	if seq, keep, write := fn(sess, regs); write {
		path := filepath.Join(dir, "sessions.json")
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		tmp := fmt.Sprintf("%s.%s.tmp", path, hex.EncodeToString(rnd[:]))
		return fsx.WritePrivateReplace(tmp, path, pyjson.Compact(pyjson.Obj{{K: "v", V: 1}, {K: "seq", V: seq}, {K: "regs", V: keep}})) == nil
	}
	return false
}

func procLive(pid int, start string) bool {
	s, err := pf.ProcStart(pid)
	return pid > 0 && err == nil && s == start
}

func newestHostReg(dir string, host HostIdentity) *sessionReg {
	if !host.Valid() || dir == "" {
		return nil
	}
	_, regs := readSessionsDoc(dir)
	var best *sessionReg
	for i := range regs {
		if r := &regs[i]; r.pid == host.PID && r.start == host.Start && (best == nil || r.seq > best.seq) {
			best = r
		}
	}
	return best
}

func hostSessionReg(dir string, host HostIdentity, sid string) *sessionReg {
	if !host.Valid() || dir == "" || sid == "" {
		return nil
	}
	_, regs := readSessionsDoc(dir)
	var best *sessionReg
	for i := range regs {
		if r := &regs[i]; r.pid == host.PID && r.start == host.Start && r.sid == sid && (best == nil || r.seq > best.seq) {
			best = r
		}
	}
	return best
}

type hostBinding struct {
	sid string
	bd  map[string]any
	reg sessionReg
}

// isActiveSessionBinding reports whether reg is the current, non-superseded binding of its cell
// in binds (latest bind wins; a stale sid left behind after a cell move never resolves as bound).
func isActiveSessionBinding(binds map[string]any, reg sessionReg) (map[string]any, bool) {
	sm, _ := binds["sessions"].(map[string]any)
	bd, _ := sm[reg.sid].(map[string]any)
	if bd == nil {
		return nil, false
	}
	iid, okIID := bd["instance_id"].(string)
	bseq, okSeq := pyjson.Int(bd["seq"])
	_, isBool := bd["seq"].(bool)
	if !okIID || iid == "" || isBool || !okSeq || (reg.fork && bseq <= reg.seq) {
		return nil, false
	}
	if latestBoundSID(binds, iid) != reg.sid {
		return nil, false
	}
	return bd, true
}

func resolveSessionBinding(dir string, host HostIdentity, sid string) (map[string]any, bool) {
	reg := hostSessionReg(dir, host, sid)
	if reg == nil {
		return nil, false
	}
	binds := readAttachJSON(filepath.Join(dir, "bindings.json"))
	return isActiveSessionBinding(binds, *reg)
}

func resolveHostBindings(dir string, host HostIdentity) []hostBinding {
	if !host.Valid() || dir == "" {
		return nil
	}
	_, regs := readSessionsDoc(dir)
	binds := readAttachJSON(filepath.Join(dir, "bindings.json"))
	return resolveHostBindingsFrom(regs, binds, host)
}

func resolveHostBindingsFrom(regs []sessionReg, binds map[string]any, host HostIdentity) []hostBinding {
	if !host.Valid() {
		return nil
	}
	bySID := map[string]sessionReg{}
	for _, r := range regs {
		if r.pid != host.PID || r.start != host.Start {
			continue
		}
		if prev, ok := bySID[r.sid]; !ok || r.seq > prev.seq {
			bySID[r.sid] = r
		}
	}
	var out []hostBinding
	for _, reg := range bySID {
		bd, ok := isActiveSessionBinding(binds, reg)
		if !ok {
			continue
		}
		out = append(out, hostBinding{sid: reg.sid, bd: bd, reg: reg})
	}
	return out
}

// ActiveHostSession returns the newest non-fork session_id registered in sessions.json
// for the given verified Antigravity host, or "" when absent, forked, or invalid.
func ActiveHostSession(attachDir string, host HostIdentity) string {
	reg := newestHostReg(attachDir, host)
	if reg == nil || reg.fork || !agyattach.ConvIDRe.MatchString(reg.sid) {
		return ""
	}
	return reg.sid
}

// ResolveHostBinding resolves the active (session_id, binding, bound) for host in dir.
func ResolveHostBinding(dir string, host HostIdentity) (string, map[string]any, bool) {
	return resolveHostBinding(dir, host)
}

func resolveHostBinding(dir string, host HostIdentity) (string, map[string]any, bool) {
	reg := newestHostReg(dir, host)
	if reg == nil {
		return "", nil, false
	}
	binds := readAttachJSON(filepath.Join(dir, "bindings.json"))
	bd, ok := isActiveSessionBinding(binds, *reg)
	if !ok {
		return "", nil, false
	}
	return reg.sid, bd, true
}
