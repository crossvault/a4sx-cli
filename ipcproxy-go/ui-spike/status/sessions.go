package status

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Session is one Claude Code or Antigravity session on this computer: registered with a4sx (attach/sessions.json),
// bound to a cell (attach/bindings.json), or running and not known to a4sx yet (~/.claude/sessions/<pid>.json; the
// .key files next to those records are never read).
type Session struct {
	SessionID     string `json:"session_id"`
	PID           int    `json:"pid"`
	Live          bool   `json:"live"`
	Cell          string `json:"cell"`
	InstanceID    string `json:"instance_id,omitempty"`
	Mesh          string `json:"mesh"`
	Name          string `json:"name"`
	Entrypoint    string `json:"entrypoint"`
	Harness       string `json:"harness,omitempty"`
	Status        string `json:"status"`
	Inbox         string `json:"inbox"`
	Since         string `json:"since"`
	Cwd           string `json:"cwd"`                 // the real folder: the app opens it
	CwdShown      string `json:"cwd_shown,omitempty"` // to show in its place, when it has characters that can't be seen
	HostSessionID string `json:"host_session_id"`
	A4SX          bool   `json:"a4sx"`
}

type ccRecord struct {
	PID           int    `json:"pid"`
	SessionID     string `json:"sessionId"`
	Cwd           string `json:"cwd"`
	ProcStart     string `json:"procStart"`
	Entrypoint    string `json:"entrypoint"`
	HostSessionID string `json:"hostSessionId"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	Socket        string `json:"messagingSocketPath"`
}

func inboxOf(sock string) string {
	switch {
	case strings.HasPrefix(strings.ToLower(sock), `\\.\pipe\`):
		return "pipe"
	case sock != "":
		return "socket"
	}
	return ""
}

var (
	pidJSON        = regexp.MustCompile(`^\d+\.json$`)
	agyBrainUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	agyBrainNowFn  = time.Now
)

const (
	agyBrainActiveWindow = 30 * time.Minute
	maxAgyBrainSessions  = 20
)

// isMirrorCwd reports whether cwd is an a4sx synthetic IPC peer-mirror path
// (e.g. "/a4sx-ipc-mirror/<peer>", "\a4sx-ipc-mirror\<peer>", "C:\a4sx-ipc-mirror\<peer>").
// Peer mirror records are written into ~/.claude/sessions/ for Claude Code IPC discovery
// and must never be listed as local unattached sessions.
func isMirrorCwd(cwd string) bool {
	s := strings.TrimSpace(cwd)
	if s == "" {
		return false
	}
	s = strings.ToLower(strings.ReplaceAll(s, `\`, "/"))
	for _, seg := range strings.Split(s, "/") {
		if seg == "a4sx-ipc-mirror" {
			return true
		}
	}
	return false
}

func isRegularDirNoSymlink(path string) (os.FileInfo, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(path) {
		return nil, false
	}
	return fi, true
}

type agyBrainEntry struct {
	sid   string
	mtime time.Time
}

// discoverAgyBrainSessions scans ~/.gemini/antigravity/brain read-only (metadata Lstat only,
// never following symlinks or reading conversation content) to surface live, unattached
// Antigravity conversations — including those opened with no active workspace — that have
// not yet registered in attach/sessions.json.
func discoverAgyBrainSessions(agyBrainDir string, seen map[string]bool) []Session {
	dir := strings.TrimSpace(agyBrainDir)
	if dir == "" {
		return nil
	}
	if _, ok := isRegularDirNoSymlink(dir); !ok {
		return nil
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	cutoff := agyBrainNowFn().Add(-agyBrainActiveWindow)
	var cands []agyBrainEntry
	for _, e := range ents {
		if typ := e.Type(); typ&os.ModeSymlink != 0 || (typ != 0 && !typ.IsDir()) {
			continue
		}
		sid := e.Name()
		if !agyBrainUUIDRe.MatchString(sid) || ValidateSessionID(sid) != nil {
			continue
		}
		if seen != nil && seen[sid] {
			continue
		}
		convDir := filepath.Join(dir, sid)
		fi, ok := isRegularDirNoSymlink(convDir)
		if !ok {
			continue
		}
		latest := fi.ModTime()
		logsDir := filepath.Join(convDir, ".system_generated", "logs")
		if _, okLogs := isRegularDirNoSymlink(logsDir); okLogs {
			for _, logName := range []string{"transcript.jsonl", "transcript_full.jsonl"} {
				logPath := filepath.Join(logsDir, logName)
				if lfi, lerr := os.Lstat(logPath); lerr == nil && lfi.Mode().IsRegular() && !pf.IsReparsePoint(logPath) {
					if lfi.ModTime().After(latest) {
						latest = lfi.ModTime()
					}
				}
			}
		}
		if latest.Before(cutoff) {
			continue
		}
		cands = append(cands, agyBrainEntry{sid: sid, mtime: latest})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if !cands[i].mtime.Equal(cands[j].mtime) {
			return cands[i].mtime.After(cands[j].mtime)
		}
		return cands[i].sid < cands[j].sid
	})
	if len(cands) > maxAgyBrainSessions {
		cands = cands[:maxAgyBrainSessions]
	}
	out := make([]Session, 0, len(cands))
	for _, c := range cands {
		out = append(out, Session{
			SessionID:  c.sid,
			Live:       true,
			Entrypoint: "agy-attach",
			Harness:    "agy-attach",
			Since:      c.mtime.UTC().Format(time.RFC3339),
		})
	}
	return out
}

// Sessions is the prototype's attached_sessions(): one row per session, running ones first.
func Sessions() []Session {
	return SessionsInDirs(A4SX(), ClaudeSessionsDir(), AntigravityBrainDir())
}

// SessionsInDir reads session records from explicit a4sx and Claude session directories (used by tests).
func SessionsInDir(a4sxDir, claudeSessionsDir string) []Session {
	return SessionsInDirs(a4sxDir, claudeSessionsDir, "")
}

// SessionsInDirs reads session records from explicit a4sx, Claude session, and Antigravity brain directories.
func SessionsInDirs(a4sxDir, claudeSessionsDir, agyBrainDir string) []Session {
	rows, _ := sessionsInDirsWithBound(a4sxDir, claudeSessionsDir, agyBrainDir)
	return rows
}

func sessionsInDirsWithBound(a4sxDir, claudeSessionsDir, agyBrainDir string) ([]Session, map[string]bool) {
	d := filepath.Join(a4sxDir, "attach")
	var regs struct {
		Regs []struct {
			HostPID   int    `json:"host_pid"`
			ProcStart any    `json:"proc_start"`
			SessionID string `json:"session_id"`
			Source    string `json:"source"`
			Seq       int    `json:"seq"`
			Cwd       string `json:"cwd"`
			At        string `json:"at"`
			Harness   string `json:"harness"`
		} `json:"regs"`
	}
	var binds struct {
		Sessions map[string]struct {
			Cell       string `json:"cell"`
			InstanceID string `json:"instance_id"`
			MeshName   string `json:"mesh_name"`
			Entrypoint string `json:"cc_entrypoint"`
			Harness    string `json:"harness"`
			ProxyKind  string `json:"proxy_kind"`
			Seq        int    `json:"seq"`
			Cwd        string `json:"cwd"`
		} `json:"sessions"`
	}
	readJSON(filepath.Join(d, "sessions.json"), 8<<20, &regs)
	readJSON(filepath.Join(d, "bindings.json"), 8<<20, &binds)

	// Index non-secret cell metadata from attach/cells/*.json so bindings carrying only instance_id
	// or agy_attach: true resolve their cell name and harness cleanly.
	cellByIID := map[string]attachCellState{}
	cellByName := map[string]attachCellState{}
	for _, cs := range readAttachCellStates(a4sxDir) {
		if cs.InstanceID != "" {
			cellByIID[cs.InstanceID] = cs
		}
		if cs.Cell != "" {
			cellByName[cs.Cell] = cs
		}
	}
	harnessFromSyntheticSID := func(sid string) string {
		low := strings.ToLower(strings.TrimSpace(sid))
		for _, p := range []struct{ prefix, harness string }{
			{"claude-desktop-", "claude-desktop"},
			{"chatgpt-", "chatgpt"},
			{"codex-cli-", "codex"},
			{"codex-desktop-", "codex"},
			{"codex-", "codex"},
			{"opencode-", "opencode"},
			{"grok-build-", "grok"},
			{"grok-", "grok"},
			{"cursor-", "cursor"},
		} {
			if strings.HasPrefix(low, p.prefix) {
				return p.harness
			}
		}
		return ""
	}
	resolveCellAndHarness := func(sid, cell, iid, bindHarness, bindProxyKind, regHarness, ep string) (string, string, string) {
		var cs attachCellState
		hasCS := false
		if iid != "" {
			cs, hasCS = cellByIID[iid]
		}
		if !hasCS && cell != "" {
			cs, hasCS = cellByName[cell]
		}
		if cell == "" && hasCS {
			cell = cs.Cell
		}
		h := DetectHarness(bindHarness, regHarness, hasCS && cs.AgyAttach)
		if isGenericHarnessPlaceholder(h) && hasCS {
			csH := cs.Harness
			if isGenericHarnessPlaceholder(csH) && strings.TrimSpace(cs.HarnessDisplay) != "" {
				csH = cs.HarnessDisplay
			}
			if cand := DetectHarness(csH, "", cs.AgyAttach); !isGenericHarnessPlaceholder(cand) {
				h = cand
			}
		}
		if isGenericHarnessPlaceholder(h) {
			if cand := harnessFromSyntheticSID(sid); cand != "" {
				h = cand
			}
		}
		if isGenericHarnessPlaceholder(h) {
			if cand := DetectHarness("", ep, false); !isGenericHarnessPlaceholder(cand) {
				h = cand
			}
		}
		if h == "" && strings.TrimSpace(bindProxyKind) != "" {
			h = strings.TrimSpace(bindProxyKind)
		}
		if h == "" && strings.EqualFold(strings.TrimSpace(ep), "cli") {
			// "cli" comes only from Claude Code's own record: a chat in a terminal. The plugin's registration names no
			// program, and the same chat was listed a second time, under a program called "Cli".
			h = "claude-code"
		}
		if ep == "" && IsAgyHarness(h) {
			ep = "agy-attach"
		}
		return cell, h, ep
	}

	sdir := claudeSessionsDir
	newest := map[string]int{}
	for i, r := range regs.Regs {
		if r.HostPID <= 0 {
			continue
		}
		if j, ok := newest[r.SessionID]; !ok || r.Seq > regs.Regs[j].Seq {
			newest[r.SessionID] = i
		}
	}
	type pidKey struct {
		pid   int
		start string
	}
	aliveCache := map[pidKey]bool{}
	isAlive := func(pid int, start string) bool {
		k := pidKey{pid: pid, start: start}
		if v, ok := aliveCache[k]; ok {
			return v
		}
		v := procAliveFn(pid, start)
		aliveCache[k] = v
		return v
	}
	var rows []Session
	seen := map[string]bool{}
	for sid, i := range newest {
		r := regs.Regs[i]
		live := isAlive(r.HostPID, procStartString(r.ProcStart))
		var rec ccRecord
		if sdir != "" {
			readJSON(filepath.Join(sdir, fmt.Sprintf("%d.json", r.HostPID)), 1<<20, &rec)
		}
		if rec.SessionID != "" && rec.SessionID != sid {
			rec = ccRecord{}
		}
		b := binds.Sessions[sid]
		ep := rec.Entrypoint
		if ep == "" {
			ep = b.Entrypoint
		}
		cell, h, ep := resolveCellAndHarness(sid, plainChars(b.Cell), b.InstanceID, b.Harness, b.ProxyKind, r.Harness, ep)
		cwd := r.Cwd
		if cwd == "" {
			cwd = b.Cwd
		}
		if cell == "" && isMirrorCwd(cwd) {
			seen[sid] = true
			continue
		}
		if h == "" && agyBrainDir != "" && agyBrainUUIDRe.MatchString(sid) {
			if _, ok := isRegularDirNoSymlink(filepath.Join(agyBrainDir, sid)); ok {
				h = "agy-attach"
				if ep == "" {
					ep = "agy-attach"
				}
			}
		}
		pluginActive := !strings.EqualFold(strings.TrimSpace(r.Source), "day0")
		rows = append(rows, Session{SessionID: sid, PID: r.HostPID, Live: live, Cell: cell, InstanceID: b.InstanceID,
			Mesh: plainChars(b.MeshName), Name: rec.Name, Entrypoint: ep, Harness: h, Status: rec.Status,
			Inbox: inboxOf(rec.Socket), Since: r.At, Cwd: cwd, HostSessionID: rec.HostSessionID, A4SX: pluginActive})
		seen[sid] = true
	}
	bindSIDs := make([]string, 0, len(binds.Sessions))
	for sid := range binds.Sessions {
		bindSIDs = append(bindSIDs, sid)
	}
	sort.Slice(bindSIDs, func(i, j int) bool {
		ai, aj := binds.Sessions[bindSIDs[i]], binds.Sessions[bindSIDs[j]]
		if ai.Seq != aj.Seq {
			return ai.Seq > aj.Seq
		}
		return bindSIDs[i] > bindSIDs[j]
	})
	for _, sid := range bindSIDs { // bound, no registered process right now (newest seq first)
		if !seen[sid] {
			b := binds.Sessions[sid]
			cell, h, ep := resolveCellAndHarness(sid, plainChars(b.Cell), b.InstanceID, b.Harness, b.ProxyKind, "", b.Entrypoint)
			rows = append(rows, Session{SessionID: sid, Cell: cell, InstanceID: b.InstanceID, Mesh: plainChars(b.MeshName),
				Entrypoint: ep, Harness: h, Cwd: b.Cwd, A4SX: true})
			seen[sid] = true
		}
	}
	if sdir != "" {
		ents, _ := os.ReadDir(sdir)
		for _, e := range ents { // running sessions a4sx doesn't know yet
			if !pidJSON.MatchString(e.Name()) {
				continue
			}
			var rec ccRecord
			if !readJSON(filepath.Join(sdir, e.Name()), 1<<20, &rec) || rec.SessionID == "" || seen[rec.SessionID] {
				continue
			}
			if isMirrorCwd(rec.Cwd) {
				continue
			}
			if !procAliveFn(rec.PID, rec.ProcStart) {
				continue
			}
			h := DetectHarness("", rec.Entrypoint, false)
			if isGenericHarnessPlaceholder(h) {
				// Records in claudeSessionsDir (~/.claude/sessions/*.json) belong to Claude Code
				// even when entrypoint is the generic "cli" string.
				h = "claude-code"
			}
			rows = append(rows, Session{SessionID: rec.SessionID, PID: rec.PID, Live: true, Name: rec.Name,
				Entrypoint: rec.Entrypoint, Harness: h, Status: rec.Status, Inbox: inboxOf(rec.Socket), Cwd: rec.Cwd,
				HostSessionID: rec.HostSessionID})
			seen[rec.SessionID] = true
		}
	}
	if agyBrainDir != "" {
		rows = append(rows, discoverAgyBrainSessions(agyBrainDir, seen)...)
	}
	for i := range rows {
		s := &rows[i]
		for _, text := range []*string{&s.Name, &s.Entrypoint, &s.Harness, &s.Status} {
			*text = plainChars(*text)
		}
		if shown := plainChars(s.Cwd); shown != s.Cwd {
			s.CwdShown = shown
		}
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Live != b.Live {
			return a.Live
		}
		if (a.Cell == "") != (b.Cell == "") {
			return a.Cell != ""
		}
		return a.Cell+a.Since < b.Cell+b.Since
	})
	boundSIDs := make(map[string]bool, len(binds.Sessions))
	for sid := range binds.Sessions {
		if ts := strings.TrimSpace(sid); ts != "" {
			boundSIDs[ts] = true
		}
	}
	return rows, boundSIDs
}

const (
	maxCodexSessionIndexBytes = 4 << 20 // 4 MiB tail window
	maxCodexSessions          = 50
)

var errCodexIndexRefused = errors.New("codex_index_refused")

// codexSessionEntry is one unattached ChatGPT/Codex chat read from session_index.jsonl.
// ThreadName is local-only and must never be logged, included in diagnose, or sent to any server/mesh.
type codexSessionEntry struct {
	ID         string
	ThreadName string
	UpdatedAt  time.Time
	HasUpdated bool
	Order      int
}

// codexSessionsInDir reads $CODEX_HOME/session_index.jsonl read-only, no-follow (with
// FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE on Windows), closing the file immediately
// after reading bytes into memory and NEVER opening or statting any .lock files.
// Files over 4 MiB read the last 4 MiB from the first full line onward.
// It ranks strictly by updated_at descending, excludes already-bound IDs, caps at 50 newest,
// skips a broken last line ONLY when the file does not end with a newline, and returns
// (nil, TextCodexSessionIndexUnknownFormat) on any unknown/changed file format without guessing.
func codexSessionsInDir(codexHome string, boundSIDs map[string]bool) ([]codexSessionEntry, string) {
	codexHome = strings.TrimSpace(codexHome)
	if codexHome == "" {
		return nil, ""
	}
	idxPath := filepath.Join(codexHome, "session_index.jsonl")
	raw, trimmedHead, err := readNoFollowTail(idxPath, maxCodexSessionIndexBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, errCodexIndexRefused) {
			return nil, ""
		}
		return nil, ""
	}
	if trimmedHead {
		nl := bytes.IndexByte(raw, '\n')
		if nl < 0 {
			return nil, TextCodexSessionIndexUnknownFormat
		}
		raw = raw[nl+1:]
	}

	endsWithNewline := len(raw) > 0 && raw[len(raw)-1] == '\n'

	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), maxCodexSessionIndexBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	if err := sc.Err(); err != nil {
		return nil, TextCodexSessionIndexUnknownFormat
	}

	byID := map[string]codexSessionEntry{}
	order := 0
	for i, line := range lines {
		order++
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			// Skip only an incomplete/half-written final line when the file does NOT end with '\n'
			// and at least one valid preceding chat exists.
			if !endsWithNewline && i == len(lines)-1 && len(byID) > 0 {
				break
			}
			return nil, TextCodexSessionIndexUnknownFormat
		}
		if obj == nil {
			return nil, TextCodexSessionIndexUnknownFormat
		}
		rawID, hasID := obj["id"]
		id, okID := rawID.(string)
		id = strings.TrimSpace(id)
		if !hasID || !okID || id == "" || ValidateSessionID(id) != nil {
			return nil, TextCodexSessionIndexUnknownFormat
		}
		threadName := ""
		if rawName, hasName := obj["thread_name"]; hasName && rawName != nil {
			ns, okName := rawName.(string)
			if !okName {
				return nil, TextCodexSessionIndexUnknownFormat
			}
			threadName = strings.TrimSpace(plainChars(ns))
		}
		var updatedAt time.Time
		hasUpdated := false
		if rawUpd, hasUpd := obj["updated_at"]; hasUpd && rawUpd != nil {
			us, okUpd := rawUpd.(string)
			if !okUpd {
				return nil, TextCodexSessionIndexUnknownFormat
			}
			us = strings.TrimSpace(us)
			if us != "" {
				if t, err := time.Parse(time.RFC3339Nano, us); err == nil {
					updatedAt = t
					hasUpdated = true
				} else if t, err := time.Parse(time.RFC3339, us); err == nil {
					updatedAt = t
					hasUpdated = true
				}
			}
		}
		cand := codexSessionEntry{
			ID:         id,
			ThreadName: threadName,
			UpdatedAt:  updatedAt,
			HasUpdated: hasUpdated,
			Order:      order,
		}
		if prev, exists := byID[id]; exists {
			if cand.HasUpdated && (!prev.HasUpdated || cand.UpdatedAt.After(prev.UpdatedAt) || (cand.UpdatedAt.Equal(prev.UpdatedAt) && cand.Order > prev.Order)) {
				byID[id] = cand
			} else if !cand.HasUpdated && !prev.HasUpdated && cand.Order > prev.Order {
				byID[id] = cand
			}
		} else {
			byID[id] = cand
		}
	}

	out := make([]codexSessionEntry, 0, len(byID))
	for id, e := range byID {
		if boundSIDs != nil && boundSIDs[id] {
			continue
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.HasUpdated != b.HasUpdated {
			return a.HasUpdated
		}
		if a.HasUpdated && !a.UpdatedAt.Equal(b.UpdatedAt) {
			return a.UpdatedAt.After(b.UpdatedAt)
		}
		if a.Order != b.Order {
			return a.Order > b.Order
		}
		return a.ID < b.ID
	})
	if len(out) > maxCodexSessions {
		out = out[:maxCodexSessions]
	}
	return out, ""
}
