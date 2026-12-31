package ccplugin

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	hookStdinMax    = 64 * 1024
	hookStdinBigMax = 16 << 20
)

var findHostFunc = FindClaudeHost

// RunHook executes `cc-plugin hook <subcommand>` (strict arity: exactly 1 arg, N3).
func RunHook(args []string, stdin io.Reader, stdout io.Writer) int {
	if len(args) != 1 {
		return 2
	}
	switch args[0] {
	case "session-start":
		runHookStart(readStdinJSON(stdin, hookStdinMax), stdout)
		return 0
	case "session-end":
		runHookEnd(readStdinJSON(stdin, hookStdinMax))
		return 0
	case "mode":
		runHookMode(readStdinJSONBig(stdin))
		return 0
	default:
		return 2
	}
}

func readStdinJSON(r io.Reader, limit int64) map[string]any {
	if r == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil
	}
	m, _ := pyjson.LoadsObject(raw)
	return m
}

func readStdinJSONBig(r io.Reader) map[string]any {
	if r == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(r, hookStdinBigMax))
	_, _ = io.Copy(io.Discard, r) // drain the rest so the host never sees a broken pipe
	if err != nil || len(raw) == 0 {
		return nil
	}
	m, _ := pyjson.LoadsObject([]byte(pyjson.DecodeReplace(raw)))
	return m
}

func appendEnvFile(sid, cell string) {
	p := os.Getenv("CLAUDE_ENV_FILE")
	if p == "" || !filepath.IsAbs(p) || !idRe.MatchString(sid) || !idRe.MatchString(cell) {
		return
	}
	f, err := pf.OpenNoFollow(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString("export A4SX_SESSION_ID=" + sid + "\nexport A4SX_CELL=" + cell + "\n")
}

// sameRun: sid is the session this very process had last. A compaction then changes nothing about its permission mode:
// forgetting it left an idle cell without messages until its next prompt.
func sameRun(d string, host HostIdentity, sid string) bool {
	var last *sessionReg
	sess := loadSessionsDoc(d)
	for i := range sess.regs {
		r := &sess.regs[i]
		if r.pid == host.PID && r.start == host.Start && (last == nil || r.seq > last.seq) {
			last = r
		}
	}
	return last != nil && last.sid == sid
}

func resetModeFile(attachDir, sid string) {
	modesDir := filepath.Join(attachDir, modesDirName)
	_ = os.Remove(filepath.Join(modesDir, sid+".json"))
	entries, err := os.ReadDir(modesDir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-time.Hour)
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasPrefix(name, ".m-") {
			continue
		}
		p := filepath.Join(modesDir, name)
		if fi, err := os.Lstat(p); err == nil && fi.ModTime().Before(cutoff) {
			_ = os.Remove(p)
		}
	}
}

// keptOutFile and keptOutMax: "session id instance id" of the lines said.
const (
	keptOutFile = "kept-out.json"
	keptOutMax  = 64
)

// keptOutLocked is _cca_kept_out_locked: the line for the person when a launched cell's session (launch nil: it can't
// be told) doesn't take over the cell of the binding other, which stays as it is; "" when it was said in this session
// or other is this very cell.
func keptOutLocked(d string, launch *launchCell, sid string, other map[string]any) string {
	own, o, differs := otherCell(launch, other)
	if !differs {
		return ""
	}
	p, key := filepath.Join(d, keptOutFile), sid+" "+strField(other, "instance_id")
	var said []any
	l, _ := readAttachJSON(p)["said"].([]any)
	for _, x := range l {
		if v, ok := x.(string); ok {
			if v == key {
				return ""
			}
			said = append(said, v)
		}
	}
	said = append(said, key)
	_ = writeAttachJSON(p, pyjson.Obj{{K: "v", V: 1}, {K: "said", V: said[max(0, len(said)-keptOutMax):]}})
	if launch == nil {
		return fmtText(TextHKeptOutUnsure, "other", o)
	}
	return fmtText(TextHKeptOut, "cell", own, "other", o)
}

// otherCell is _cca_other_cell: this session's cell (empty: it can't be told) and the cell of the binding other;
// false when that is this very cell.
func otherCell(launch *launchCell, other map[string]any) (string, string, bool) {
	o := meshClean(other["cell"], 64)
	if launch == nil {
		return "", o, true
	}
	lm, _ := launch.doc["launch"].(map[string]any)
	name, mid := strField(lm, "cell"), strField(lm, "mesh_id")
	if name == "" {
		name = launch.name
	}
	if strField(other, "cell") == name && (mid == "" || mid == strField(other, "mesh_id")) {
		return "", o, false
	}
	return meshClean(name, 64), o, true
}

// adoptableLocked is Python's _cca_adoptable (B2a, rule b); it changes nothing:
// when a startup/resume session has no binding and exactly ONE stored cell has a binding
// whose previous host is dead (and no live host holds it), it is that cell if same folder or both desktop chats.
func adoptableLocked(sess *sessionsDoc, binds *bindingsDoc, host HostIdentity, cwd string) (string, map[string]any, map[string]string) {
	held := map[string]bool{}
	seenHosts := map[HostIdentity]bool{}
	for _, r := range sess.regs {
		hk := HostIdentity{PID: r.pid, Start: r.start}
		if seenHosts[hk] {
			continue
		}
		seenHosts[hk] = true
		if _, b, ok := resolveFromDocs(*sess, *binds, hk); ok && b != nil {
			if iid := strField(b, "instance_id"); iid != "" {
				held[iid] = true
			}
		}
	}
	free := map[string]map[string]any{}
	for _, b := range binds.sessions {
		iid := strField(b, "instance_id")
		if iid == "" || held[iid] {
			continue
		}
		cur, exists := free[iid]
		bSeq, _ := pyjson.Int(b["seq"])
		cSeq, _ := pyjson.Int(cur["seq"])
		if !exists || bSeq > cSeq {
			free[iid] = b
		}
	}
	for iid := range free {
		if loadStoredCell(iid) == nil {
			delete(free, iid)
		}
	}
	if len(free) != 1 {
		return "", nil, nil
	}
	var iid string
	var old map[string]any
	for k, v := range free {
		iid, old = k, v
	}
	kind := ccKind(host)
	if !(sameDir(cwd, strField(old, "cwd")) || (isDesktopChatKind(kind) && isDesktopChatMap(old))) {
		return "", nil, nil
	}
	return iid, old, kind
}

// adoptLocked is Python's _cca_adopt_locked: the session takes over the cell adoptableLocked finds.
func adoptLocked(d string, sess *sessionsDoc, binds *bindingsDoc, host HostIdentity, sid, cwd string) (string, map[string]any, bool) {
	iid, old, kind := adoptableLocked(sess, binds, host, cwd)
	if old == nil {
		return "", nil, false
	}
	for k, v := range binds.sessions {
		if strField(v, "instance_id") == iid {
			delete(binds.sessions, k)
		}
	}
	copied := make(map[string]any, len(old)+4)
	for k, v := range old {
		if k == "cc_entrypoint" || k == "cc_kind" {
			continue
		}
		copied[k] = v
	}
	copied["cwd"] = cwd
	copied["seq"] = nextSeq(sess, binds)
	copied["bound_at"] = nowISO()
	for k, v := range kind {
		copied[k] = v
	}
	binds.sessions[sid] = copied
	_ = saveBindingsDoc(d, *binds)
	_ = saveSessionsDoc(d, *sess)
	ccattach.ClearForgottenLocked(d, sid)
	return resolveFromDocs(*sess, *binds, host)
}

func runHookStart(inp map[string]any, stdout io.Writer) {
	defer func() { _ = recover() }()
	sid := strField(inp, "session_id")
	if !idRe.MatchString(sid) || sid == "." || sid == ".." {
		return
	}
	host, ok := findHostFunc()
	if !ok {
		return
	}
	d, err := EnsureAttachDir()
	if err != nil {
		return
	}
	cwd := strField(inp, "cwd")
	rawSource := strField(inp, "source")
	if rawSource != "compact" || !sameRun(d, host, sid) {
		resetModeFile(d, sid)
	}
	src := "startup"
	if validSrc[rawSource] {
		src = rawSource
	}

	var resolvedSID string
	var resolvedBind map[string]any
	var resolvedOK bool
	carried := false
	adopted := false
	launch := findLaunchCell(host)
	// apart: like a fork, it never inherits a binding older than itself; in doubt it takes over nothing either
	// (below: unless it is known to be launched, it keeps the one this process had for this very session)
	apart := launch != nil || maybeLaunched(host) || attachUnreadable()
	say := ""

	// Blocking lock (wait=0, N4) matching Python _CcaLock(d).
	_ = withAttachLock(d, 0, func() error {
		sess := loadSessionsDoc(d)
		binds := loadBindingsDoc(d)
		pruneSessions(&sess)

		var prev *sessionReg
		for i := range sess.regs {
			r := &sess.regs[i]
			if r.pid == host.PID && r.start == host.Start {
				if prev == nil || r.seq > prev.seq {
					prev = r
				}
			}
		}

		hadSID, _, had := resolveFromDocs(sess, binds, host) // what counted before this reg
		kept := apart && launch == nil && had && hadSID == sid
		fork := src == "fork" || apart && !kept

		seq := nextSeq(&sess, &binds)
		rec := map[string]any{
			"host_pid":   host.PID,
			"proc_start": host.Start,
			"session_id": sid,
			"source":     src,
			"fork":       fork,
			"seq":        seq,
			"cwd":        cwd,
			"at":         nowISO(),
			"cc_config":  UserClaudeDir(),
		}
		if kept {
			rec["kept"] = true
		}
		sess.regs = append(sess.regs, sessionReg{
			pid: host.PID, start: host.Start, sid: sid, seq: seq, fork: fork, record: rec,
		})
		if len(sess.regs) > maxSessionRegs {
			sess.regs = sess.regs[len(sess.regs)-maxSessionRegs:]
		}
		_ = saveSessionsDoc(d, sess)

		var keptOut map[string]any
		if (rawSource == "clear" || rawSource == "compact") && prev != nil && prev.sid != sid {
			old, exists := binds.sessions[prev.sid]
			if oldSeq, _ := pyjson.Int(old["seq"]); exists && !(prev.fork && oldSeq <= prev.seq) { // it counted for that session
				if launch != nil || apart && !prev.fork && prev.record["kept"] != true {
					keptOut = old // a launched cell takes none along; else: taken over by an older a4sx's hook
				} else {
					carried = true
					delete(binds.sessions, prev.sid)
					copied := make(map[string]any, len(old)+2)
					for k, v := range old {
						copied[k] = v
					}
					copied["seq"] = nextSeq(&sess, &binds)
					copied["bound_at"] = nowISO()
					binds.sessions[sid] = copied
					_ = saveBindingsDoc(d, binds)
					_ = saveSessionsDoc(d, sess)
				}
			}
		}
		resolvedSID, resolvedBind, resolvedOK = resolveFromDocs(sess, binds, host)
		if !resolvedOK && (src == "startup" || src == "resume") {
			if !apart {
				resolvedSID, resolvedBind, resolvedOK = adoptLocked(d, &sess, &binds, host, sid, cwd)
				adopted = resolvedOK
			} else if keptOut = binds.sessions[sid]; keptOut == nil {
				_, keptOut, _ = adoptableLocked(&sess, &binds, host, cwd)
			}
		}
		if !resolvedOK && keptOut != nil {
			say = keptOutLocked(d, launch, sid, keptOut)
		}
		return nil
	})

	if say != "" { // shown to the person, not to the agent
		_, _ = io.WriteString(stdout, pyjson.Dumps(pyjson.Obj{{K: "systemMessage", V: say}})+"\n")
		return
	}
	if !resolvedOK || resolvedBind == nil {
		if launch != nil { // its mesh tools work: not the notice of a forgotten cell the conversation once was
			return
		}
		if notice, ok := ccattach.ConsumeForgottenNotice(d, sid); ok {
			_, _ = io.WriteString(stdout, notice+"\n")
		}
		return
	}
	cell := meshClean(resolvedBind["cell"], 64)
	mesh := meshLabel(resolvedBind)
	appendEnvFile(resolvedSID, strField(resolvedBind, "cell"))

	if adopted {
		_, _ = io.WriteString(stdout, fmtText(TextHTakeover, "cell", cell, "mesh", mesh)+"\n")
	}
	_, _ = io.WriteString(stdout, fmtText(TextHContext, "cell", cell, "mesh", mesh)+"\n")
	iid := strField(resolvedBind, "instance_id")
	st, _ := loadProxyState(iid)
	status := queryStatus(st, host, hookStatusTimeout)
	if removed := removedCellText(resolvedBind, status, cellRemovedCheckHookS); removed != "" {
		_, _ = io.WriteString(stdout, removed+"\n")
	} else if why := meshWhy(status); why != "" {
		_, _ = io.WriteString(stdout, fmtText(TextMeshStopped, "cell", cell, "why", why)+"\n")
	}
	watching, _ := status["watching"].(bool)
	if !carried && !watching {
		_, _ = io.WriteString(stdout, fmtText(TextNextWatch, "cmd", watchCommand(""))+"\n")
	}
	if st == nil && StartProxyFunc != nil {
		StartProxyFunc(iid)
	}
}

func runHookEnd(inp map[string]any) {
	defer func() { _ = recover() }()
	sid := strField(inp, "session_id")
	if sid == "" {
		return
	}
	if reason := strField(inp, "reason"); reason == "clear" || reason == "compact" {
		return
	}
	host, ok := findHostFunc()
	if !ok {
		return
	}
	d := AttachRoot()
	if d == "" {
		return
	}
	fi, err := os.Stat(d)
	if err != nil || !fi.IsDir() {
		return
	}
	_ = withAttachLock(d, endLockWait, func() error {
		sess := loadSessionsDoc(d)
		keep := make([]sessionReg, 0, len(sess.regs))
		for _, r := range sess.regs {
			if r.sid == sid && r.pid == host.PID && r.start == host.Start {
				continue
			}
			keep = append(keep, r)
		}
		if len(keep) != len(sess.regs) {
			sess.regs = keep
			return saveSessionsDoc(d, sess)
		}
		return nil
	})
}

func runHookMode(inp map[string]any) {
	defer func() { _ = recover() }()
	sid := strField(inp, "session_id")
	mode := strField(inp, "permission_mode")
	if !idRe.MatchString(sid) || sid == "." || sid == ".." || !validPermMode[mode] || inp["agent_id"] != nil {
		return // agent_id: a subagent's or teammate's mode is never the session's
	}
	d := AttachRoot()
	if d == "" {
		return
	}
	modesDir := filepath.Join(d, modesDirName)
	fi, err := os.Lstat(modesDir)
	if err != nil || !fi.IsDir() || isSymlinkOrReparse(modesDir, fi) {
		return
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := filepath.Join(modesDir, ".m-"+hex.EncodeToString(rnd[:]))
	// Python default json.dumps separators (S5): `{"v": 1, "perm_mode": "...", "session_id": "..."}`
	payload := pyjson.Dumps(pyjson.Obj{
		{K: "v", V: 1},
		{K: "perm_mode", V: mode},
		{K: "session_id", V: sid},
	})
	path := filepath.Join(modesDir, sid+".json")
	if hookModeFileEquals(path, payload) {
		return // it runs after every tool call: written only when unknown or changed
	}
	_ = fsx.WritePrivateReplace(tmp, path, payload)
}

func hookModeFileEquals(path, payload string) bool {
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(len(payload)) {
		return false
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(len(payload))+1))
	return err == nil && string(b) == payload
}
