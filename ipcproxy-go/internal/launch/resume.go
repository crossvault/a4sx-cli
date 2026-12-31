package launch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	CellLastSessionFile = "cell-last-session.json"
	CellLastSessionMax  = 16
	saveRunningEvery    = 2 * time.Second // a transcript that isn't there yet is looked for this often at most
)

var (
	cellSIDRE       = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`) // as amdx's _CELL_SID_RE
	projectNonAlnum = regexp.MustCompile(`[^A-Za-z0-9]`)
	ccSessionFlags  = map[string]string{"--resume": "optional", "-r": "optional", "--continue": "none", "-c": "none", "--session-id": "required", "--fork-session": "none", "--from-pr": "optional"}
	secretFlagNames = map[string]bool{"--api-key": true, "--token": true, "--secret": true, "--auth-token": true}
	winSafeTokenRE  = regexp.MustCompile(`^[A-Za-z0-9._:/\\=-]+$`)
)

type LastSessionRecord struct {
	SessionID string `json:"session_id"`
	Cwd       string `json:"cwd"`
	Updated   int64  `json:"updated"`

	unresolved bool // from the old shape: Cwd may go through a link
}

func IsHeadless(args []string) bool {
	return slices.ContainsFunc(args[:max(0, slices.Index(append(slices.Clone(args), "--"), "--"))], func(a string) bool { return a == "-p" || a == "--print" })
}
func HasClaudeSessionFlag(args []string) bool {
	return slices.ContainsFunc(args[:max(0, slices.Index(append(slices.Clone(args), "--"), "--"))], func(a string) bool { f, _, _ := strings.Cut(a, "="); return ccSessionFlags[f] != "" })
}
func CellTranscript(overlay, sid, cwd string) string {
	if !cellSIDRE.MatchString(sid) {
		return ""
	}
	root := projectsRoot(overlay)
	check := func(p string) bool { fi, err := os.Stat(p); return err == nil && fi.Mode().IsRegular() }
	if cwd != "" {
		if p := filepath.Join(root, projectNonAlnum.ReplaceAllString(cwd, "-"), sid+".jsonl"); check(p) {
			return p
		}
	}
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if p := filepath.Join(root, e.Name(), sid+".jsonl"); e.IsDir() && check(p) {
			return p
		}
	}
	return ""
}

// lastSessionEntry is one cell's entry as the Python a4sx keeps it in the same file: {"v": 1, "cells": {iid: entry}}.
// Without sid it only names the folder of a start whose session isn't known yet.
type lastSessionEntry struct {
	SID string `json:"sid,omitempty"`
	Cwd string `json:"cwd"`
	At  int64  `json:"at"`
	// Program is what the last start ran, as --harness names it. "": an older a4sx wrote the entry.
	Program string `json:"program,omitempty"`
}

const programClaude = "claude-code" // the only one that this launch starts

type lastSessionFile struct {
	V     int                         `json:"v"`
	Cells map[string]lastSessionEntry `json:"cells"`
}

// readLastSessions reads the file in both shapes: the shared one, and the one Go wrote alone up to 1.0.3
// ({iid: {session_id, cwd, updated}}), whose folders weren't resolved (second result). What can't be read is left out.
func readLastSessions(agentName string) (map[string]lastSessionEntry, map[string]bool) {
	cells, unresolved := map[string]lastSessionEntry{}, map[string]bool{}
	raw, err := cli.ReadRegularNoFollow(filepath.Join(AgentStateDir(agentName), CellLastSessionFile), 1<<20)
	var top, shared map[string]json.RawMessage
	if err != nil || json.Unmarshal([]byte(raw), &top) != nil {
		return cells, unresolved
	}
	for iid, r := range top {
		var old LastSessionRecord
		if iid != "v" && iid != "cells" && json.Unmarshal(r, &old) == nil && cellSIDRE.MatchString(old.SessionID) {
			cells[iid], unresolved[iid] = lastSessionEntry{SID: old.SessionID, Cwd: old.Cwd, At: old.Updated}, true
		}
	}
	_ = json.Unmarshal(top["cells"], &shared)
	for iid, r := range shared {
		var e lastSessionEntry
		if json.Unmarshal(r, &e) == nil && e.Cwd != "" {
			cells[iid] = e
			delete(unresolved, iid)
		}
	}
	return cells, unresolved
}

func LoadLastSession(agentName, instanceID string) *LastSessionRecord {
	cells, unresolved := readLastSessions(agentName)
	e, ok := cells[instanceID]
	if instanceID == "" || !ok || !cellSIDRE.MatchString(e.SID) {
		return nil
	}
	return &LastSessionRecord{SessionID: e.SID, Cwd: e.Cwd, Updated: e.At, unresolved: unresolved[instanceID]}
}

func SaveLastSession(agentName, instanceID, sid, cwd string) error {
	if instanceID == "" || !cellSIDRE.MatchString(sid) || !filepath.IsAbs(cwd) {
		return nil
	}
	return writeLastSession(agentName, instanceID, sid, resolvedFolder(cwd))
}

// saveStart records the folder of a start before Claude Code runs (cli/amdx.py _cell_last_start). sid is the session
// a4sx itself continues, or "": then the last one of this same folder stays, as an empty session never replaces it, and
// one of another folder goes, as it can't be continued from here.
func saveStart(agentName, instanceID, sid, cwd string) error {
	if instanceID == "" || !filepath.IsAbs(cwd) {
		return nil
	}
	cwd = resolvedFolder(cwd)
	if sid == "" {
		cells, unresolved := readLastSessions(agentName)
		old := cells[instanceID]
		if unresolved[instanceID] {
			old.Cwd = resolvedFolder(old.Cwd)
		}
		if old.Cwd != "" && samePath(old.Cwd, cwd) {
			sid = old.SID
		}
	}
	if !cellSIDRE.MatchString(sid) {
		sid = ""
	}
	return writeLastSession(agentName, instanceID, sid, cwd)
}

// LastFolder is the folder this cell was last started in, also when nobody has typed anything there yet; "" when that
// isn't known, or the folder is gone or doesn't answer.
func LastFolder(agentName, instanceID string) string {
	cells, _ := readLastSessions(agentName)
	folder := cells[instanceID].Cwd
	if instanceID == "" || !filepath.IsAbs(folder) ||
		!lookBounded(func() bool { fi, err := os.Stat(folder); return err == nil && fi.IsDir() }) {
		return ""
	}
	return folder
}

func writeLastSession(agentName, instanceID, sid, cwd string) error {
	dir := AgentStateDir(agentName)
	if err := ensurePrivateStateDir(dir); err != nil {
		return err
	}
	m, _ := readLastSessions(agentName)
	m[instanceID] = lastSessionEntry{SID: sid, Cwd: cwd, At: time.Now().Unix(), Program: programClaude}
	for len(m) > CellLastSessionMax {
		oldest := ""
		for k, v := range m {
			if k != instanceID && (oldest == "" || v.At < m[oldest].At || (v.At == m[oldest].At && k < oldest)) {
				oldest = k
			}
		}
		delete(m, oldest)
	}
	data, _ := json.MarshalIndent(lastSessionFile{V: 1, Cells: m}, "", "  ")
	return cli.WritePrivate(filepath.Join(dir, CellLastSessionFile), append(data, '\n'))
}

// resolvedFolder is p without links; on Windows also with long names.
func resolvedFolder(p string) string {
	p = evalSymlinksBestEffort(p)
	if cli.Win() {
		if long, err := filepath.EvalSymlinks(p); err == nil {
			return long
		}
	}
	return p
}

// DecideResumeArgs says which conversation this start continues: Claude Code's arguments, the session id, and a line for
// the person. The id stays in one piece with its option, so it is a value whatever it looks like.
func DecideResumeArgs(opts *Options, cell *cli.Cell, overlay, cwd string) ([]string, string, string) {
	if opts.HasResume {
		return []string{map[bool]string{true: "--resume=" + opts.Resume, false: "--resume"}[opts.Resume != ""]}, opts.Resume, ""
	}
	if opts.NewSession || IsHeadless(opts.Passthrough) || HasClaudeSessionFlag(opts.Passthrough) || cell == nil {
		return nil, "", ""
	}
	rec, unknown := LoadLastSession(cell.Name, cell.InstanceID), ""
	if last := LastStart(cell.Name, cell.InstanceID); last != nil && last.Chat == ChatUnknown {
		unknown = TextLastChatUnknown
	}
	if rec == nil {
		return nil, "", unknown
	}
	short, scwd := rec.SessionID[:min(8, len(rec.SessionID))], map[bool]string{true: rec.Cwd, false: cwd}[rec.Cwd != ""]
	if CellTranscript(overlay, rec.SessionID, scwd) == "" {
		return nil, "", cli.Format(TextResumeGoneFmt, "short", short)
	}
	line := cli.Format(TextResumingCellFmt, "what", TextResumeWhatDefault, "short", short)
	if unknown != "" {
		line += "\n" + cli.Prog + ": " + unknown
	}
	return []string{"--resume=" + rec.SessionID}, rec.SessionID, line
}

// projectsRoot is where Claude Code keeps the conversations of this overlay.
func projectsRoot(overlay string) string {
	root := filepath.Join(overlay, "projects")
	if _, err := os.Lstat(root); err != nil {
		return filepath.Join(evalSymlinksBestEffort(UserClaudeDir()), "projects")
	}
	return root
}

type SessionWatch struct {
	mu                sync.Mutex
	overlay, sid, cwd string
	floor, lastMT     time.Time
	before            map[string]string
	pid               int
	saved             string    // the session SaveRunning recorded last
	looked            time.Time // when it last looked for a transcript

	// The chat, when pid itself has no session file (findChat).
	procs               procTable
	pidStart, chatStart uint64
	chat                int
	chatLook            time.Time
	wrapped             bool // pid is a program that starts others
	many, ending        bool // many: more than one could be it, so this start's conversation stays unknown
}

func NewSessionWatch(overlay string, started time.Time) *SessionWatch {
	return &SessionWatch{overlay: overlay, floor: started.Truncate(time.Second), before: readOverlayLastIDs(overlay), procs: systemProcs}
}
func (w *SessionWatch) SetHarnessPID(pid int) {
	w.mu.Lock()
	w.pid, w.pidStart, w.wrapped = pid, w.procs.start(pid), w.procs.startsOthers(pid)
	w.mu.Unlock()
}

func (w *SessionWatch) sessionFile(pid int) string {
	return filepath.Join(w.overlay, "sessions", strconv.Itoa(pid)+".json")
}

func (w *SessionWatch) Poll() {
	w.mu.Lock()
	pid, floor := w.pid, w.floor
	if fi, err := os.Lstat(w.sessionFile(pid)); pid > 0 && (err != nil || fi.ModTime().Before(floor)) {
		w.findChat()
		pid = w.chat
	}
	lastMT := w.lastMT
	w.mu.Unlock()
	if pid <= 0 {
		return
	}
	path := w.sessionFile(pid)
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.ModTime().Equal(lastMT) || fi.ModTime().Before(floor) {
		return
	}
	var d struct {
		SessionID string `json:"sessionId"`
		Cwd       string `json:"cwd"`
		PID       int    `json:"pid"`
	}
	if raw, err := cli.ReadRegularNoFollow(path, 1<<20); err != nil || json.Unmarshal([]byte(raw), &d) != nil || (d.PID != 0 && d.PID != pid) {
		return
	}
	w.mu.Lock()
	if cellSIDRE.MatchString(d.SessionID) {
		w.sid, w.cwd = d.SessionID, d.Cwd
	}
	w.lastMT = fi.ModTime()
	w.mu.Unlock()
}

// SaveRunning is Poll, and it records the cell's session while Claude Code still runs: when the computer restarts,
// nothing after Claude Code's end gets its turn. Only once the session has a transcript, so that one nobody typed in
// never replaces the one before it.
func (w *SessionWatch) SaveRunning(agentName, instanceID, cwd string) {
	w.Poll()
	w.mu.Lock()
	sid, wcwd, due := w.sid, w.cwd, w.sid != w.saved && time.Since(w.looked) >= saveRunningEvery
	if due {
		w.looked = time.Now()
	}
	w.mu.Unlock()
	if !due || sid == "" || CellTranscript(w.overlay, sid, map[bool]string{true: wcwd, false: cwd}[wcwd != ""]) == "" {
		return
	}
	if SaveLastSession(agentName, instanceID, sid, cwd) == nil {
		w.mu.Lock()
		w.saved = sid
		w.mu.Unlock()
	}
}
func (w *SessionWatch) ResolveSID(cwd string) string {
	if w == nil {
		return ""
	}
	w.Poll()
	w.mu.Lock()
	sid, wcwd, overlay, before, floor, many := w.sid, w.cwd, w.overlay, w.before, w.floor, w.many
	w.mu.Unlock()
	if many {
		return ""
	}
	if sid != "" && CellTranscript(overlay, sid, map[bool]string{true: wcwd, false: cwd}[wcwd != ""]) != "" {
		return sid
	}
	changed := map[string]bool{}
	for k, v := range readOverlayLastIDs(overlay) {
		if v != before[k] && cellSIDRE.MatchString(v) {
			changed[v] = true
		}
	}
	if len(changed) == 1 {
		for only := range changed {
			if p := CellTranscript(overlay, only, cwd); p != "" {
				if fi, err := os.Stat(p); err == nil && !fi.ModTime().Before(floor.Add(-2*time.Second)) {
					return only
				}
			}
		}
	}
	return ""
}
func readOverlayLastIDs(overlay string) map[string]string {
	out := map[string]string{}
	if obj, err := loadOrderedObj(filepath.Join(overlay, ".claude.json"), true); err == nil {
		if pv, _ := obj.Get("projects"); pv != nil {
			projs, _ := pv.(pyjson.Obj)
			for _, kv := range projs {
				if sid := cli.GetStr(kv.V, "lastSessionId"); sid != "" {
					out[kv.K] = sid
				}
			}
		}
	}
	return out
}
func FormatResumeLines(cellName string, rawArgs []string, sid string, isWin bool) []string {
	own, harness := rawArgs, []string(nil)
	if idx := slices.Index(rawArgs, "--"); idx >= 0 {
		own, harness = rawArgs[:idx], rawArgs[idx+1:]
	}
	var out, kept []string
	cellDone := false
	for i := 0; i < len(own); i++ {
		flag, val, hasEq := strings.Cut(own[i], "=")
		nextNonFlag := !hasEq && i+1 < len(own) && !strings.HasPrefix(own[i+1], "-")
		switch {
		case flag == "--cell":
			if !cellDone {
				out, cellDone = append(out, "--cell", cellName), true
			}
			if nextNonFlag {
				i++
			}
		case flag == "--new-session", flag == "--resume":
			if flag == "--resume" && nextNonFlag {
				i++
			}
		case flag == "--env", secretFlagNames[flag]:
			if !hasEq && i+1 < len(own) {
				i, val = i+1, own[i+1]
			}
			m := "<redacted>"
			if k, _, ok := strings.Cut(val, "="); flag == "--env" && ok {
				m = k + "=<redacted>"
			}
			out = append(out, map[bool][]string{true: {flag + "=" + m}, false: {flag, m}}[hasEq]...)
		default:
			out = append(out, own[i])
		}
	}
	if !cellDone {
		out = append([]string{"--cell", cellName}, out...)
	}
	for i := 0; i < len(harness); i++ {
		flag, _, hasEq := strings.Cut(harness[i], "=")
		if kind := ccSessionFlags[flag]; kind != "" {
			if kind != "none" && !hasEq && i+1 < len(harness) && (kind == "required" || !strings.HasPrefix(harness[i+1], "-")) {
				i++
			}
			continue
		}
		kept = append(kept, harness[i])
	}
	toks := append([]string{cli.Prog, "launch"}, out...)
	if sid != "" {
		toks = append(append(toks, "--", "--resume", sid), kept...)
	} else if len(kept) > 0 {
		toks = append(append(toks, "--"), kept...)
	}
	cmd, quoted := shJoin(toks), false
	if isWin {
		parts := make([]string, len(toks))
		for i, t := range toks {
			if parts[i] = t; t == "" || !winSafeTokenRE.MatchString(t) {
				quoted, parts[i] = true, "'"+psQuote(t)+"'"
			}
		}
		cmd = strings.Join(parts, " ")
	}
	lines := []string{cli.Format(TextResumeLineFmt, "cmd", cmd)}
	if sid == "" {
		lines = append(lines, cli.Format(TextResumeNoSIDFmt, "add", map[bool]string{true: "--resume", false: "-- --resume"}[slices.Contains(toks, "--")], "where", "at its end"))
	}
	if quoted {
		lines = append(lines, TextResumeWinQuotes)
	}
	return lines
}

type DiagnoseSnapshot struct {
	Cell       string `json:"cell"`
	MeshID     string `json:"mesh_id,omitempty"`
	MeshName   string `json:"mesh_name,omitempty"`
	Tier       string `json:"tier,omitempty"`
	HarnessPID int    `json:"harness_pid,omitempty"`
	ProxyPID   int    `json:"proxy_pid,omitempty"`
	ProxyExit  *int   `json:"proxy_exit,omitempty"` // the proxy's exit code (0 too), once it stopped
	Updated    string `json:"updated"`
}

func WriteDiagnoseSnapshot(overlay string, snap DiagnoseSnapshot) error {
	if snap.Updated == "" {
		snap.Updated = time.Now().UTC().Format(time.RFC3339)
	}
	data, _ := json.MarshalIndent(snap, "", "  ")
	return cli.WritePrivate(filepath.Join(overlay, DiagFile), append(data, '\n'))
}
