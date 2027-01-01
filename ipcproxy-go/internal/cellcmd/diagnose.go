package cellcmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cursorplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// amdx's CELL_DIAG_* and the shapes a report may show (_CELL_DIAG_*_RE).
const (
	diagFile       = "a4sx-diagnose.json"
	diagEveryS     = 10
	diagStaleS     = 120
	diagLogRead    = 256 << 10
	diagErrsKeep   = 20
	diagRowsKeep   = 200
	deliveriesKeep = 200
	warmingFreshS  = 600
	startMark      = "a4sx-proxy-start"
	sessionEnv     = "A4SX_MESH_SESSION"
)

var (
	meshNameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
	aidRE       = regexp.MustCompile(`^I[A-Za-z0-9_-]{43}$`)
	codeRE      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_:.-]{0,79}$`)
	idRE        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	secretishRE = regexp.MustCompile(`eyJ|sk-|gh[pousr]_|github_pat_|xox[abpr]-|-----BEGIN|(?i:OPENCODE_SERVER_PASSWORD)`)
	longRE      = regexp.MustCompile(`[A-Za-z0-9+/=_-]{40,}`)
	longOKRE    = regexp.MustCompile(`^(?:ins|msh)_[A-Za-z0-9]{1,64}$`)
	digitsDotRE = regexp.MustCompile(`^[0-9.]+$`)
	codeBadRE   = regexp.MustCompile(`:\d|\..*\.`)
	groupRE     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{1,39}$`)
	meshUpRE    = regexp.MustCompile(`^ipc-proxy: mesh: mesh mode is on\b`)
	pyStoreRE   = regexp.MustCompile(`(?i)\\windowsapps\\|\\packages\\pythonsoftwarefoundation`)
)

// errorEvents is amdx's CELL_DIAG_ERROR_EVENTS: proxy.log events that say something went wrong.
var errorEvents = map[string]bool{}

func init() {
	for _, e := range []string{"drop", "gate_refused", "nack_local", "nack_rx", "nack_ignored", "link_refused", "dial_refused", "dial_failed", "ann_refused", "relay_declined", "relay_dial_failed", "relay_conn_error", "relay_listen_failed", "mesh_link_refused", "mesh_handshake_refused", "mesh_fail_closed", "mesh_client_update_required", "mesh_stopped", "mesh_peers_unavailable", "mint_failed", "publish_failed", "registry_error", "sync_error", "link_send_failed", "mirror_error", "mirror_lost", "mirror_deliver_unavailable", "harness_ambiguous", "harness_no_key", "rcpt_untracked", "revocations_failed", "notice_dropped", "mesh_clock_skew", "mesh_part_failed", "mesh_task_failed", "agy_push_off", "agy_trust_notice"} {
		errorEvents[e] = true
	}
}

// diagFields is amdx's _CELL_DIAG_FIELDS, in its order.
var diagFields = [][2]string{{"peer", "id"}, {"name", "id"}, {"msg_id", "id"}, {"reason", "code"}, {"code", "code"},
	{"error", "code"}, {"status", "code"}, {"mode", "code"}, {"http", "int"}, {"policy_rev", "int"}, {"ok", "bool"},
	{"out", "bool"}, {"why", "code"}, {"mint", "code"}, {"detail", "code"}}

var kexValues = map[string]bool{"hybrid": true, "pq": true, "classical": true, "likely_hybrid": true, "unknown": true}

// diagValue is amdx's _cell_diag_value: v as a report may show it, else nil.
func diagValue(kind string, v any) any {
	switch kind {
	case "bool":
		if _, ok := v.(bool); ok {
			return v
		}
		return nil
	case "int":
		if n, ok := strictInt(v); ok && n >= 0 && n < 1<<40 {
			return n
		}
		return nil
	}
	s, ok := v.(string)
	if !ok || secretishRE.MatchString(s) || (longRE.MatchString(s) && !longOKRE.MatchString(s)) {
		return nil
	}
	if kind == "id" {
		if idRE.MatchString(s) && !digitsDotRE.MatchString(s) {
			return s
		}
		return nil
	}
	if codeRE.MatchString(s) && !codeBadRE.MatchString(s) {
		return s
	}
	return nil
}

// diagEvent is amdx's _cell_diag_event.
func diagEvent(ev cli.Obj) cli.Obj {
	kind, ok := get(ev, "ev").(string)
	t, ok2 := pyjson.Number(get(ev, "t"))
	if !ok || !ok2 || !(t >= 0 && t < 1<<40) {
		return nil
	}
	out := cli.Obj{{K: "t", V: int64(t)}, {K: "ev", V: kind}}
	for _, f := range diagFields {
		if x, in := ev.Get(f[0]); in {
			if v := diagValue(f[1], x); v != nil {
				out = append(out, pyjson.KV{K: f[0], V: v})
			}
		}
	}
	return out
}

type logScan struct {
	rules  cli.Obj
	errors []any
}

// scanLines is amdx's _cell_diag_scan_lines.
func (st *logScan) scanLines(lines [][]byte) {
	for _, raw := range lines {
		v, err := loadsPy(raw)
		if err != nil {
			continue
		}
		ev, ok := v.(cli.Obj)
		if !ok {
			continue
		}
		kind, _ := get(ev, "ev").(string)
		if kind != "access_rules" && !errorEvents[kind] {
			continue
		}
		e := diagEvent(ev)
		if e == nil {
			continue
		}
		if kind == "access_rules" {
			st.rules = e
			if !isFalse(get(e, "ok")) || eq(get(e, "mode"), "preset") {
				continue
			}
		}
		if len(st.errors) > diagErrsKeep-1 {
			st.errors = st.errors[len(st.errors)-(diagErrsKeep-1):]
		}
		st.errors = append(append([]any{}, st.errors...), e)
	}
}

func (st *logScan) scanFile(path string) {
	data, size, err := readTail(path, diagLogRead)
	if err != nil {
		return
	}
	lines := strings.Split(string(data), "\n")
	if size > diagLogRead {
		lines = lines[1:]
	}
	bl := make([][]byte, len(lines))
	for i, l := range lines {
		bl[i] = []byte(l)
	}
	st.scanLines(bl)
}

// logTail is amdx's _cell_diag_log_tail.
func logTail(path string) *logScan {
	st := &logScan{}
	st.scanFile(path)
	return st
}

func stateDir(name string) string {
	return filepath.Join(cli.StateHome(), cli.BrandSlug, "agents", name, "state")
}

func keyRoot() string { return filepath.Join(cli.StateHome(), cli.BrandSlug, "keys") }

// diagErr is where _mesh_cells_list's notes go during a diagnosis (Python prints them to stderr).
var diagErr = cli.Streams{Out: io.Discard, Err: io.Discard}

// cellsNamed: the entries of _mesh_cells_list(write=False) named name with an instance id.
func cellsNamed(name string) []cli.Cell {
	var out []cli.Cell
	for _, c := range cli.CellsListRW(diagErr, false).Cells {
		if c.Name == name && c.InstanceID != "" {
			out = append(out, c)
		}
	}
	return out
}

// meshOffMatch is amdx's _MESH_OFF_RE: the reason before "; mesh mode is off" or ". Mesh mode is off".
func meshOffMatch(ls string) (string, bool) {
	const pre = "ipc-proxy: mesh: "
	if !strings.HasPrefix(ls, pre) {
		return "", false
	}
	rest := ls[len(pre):]
	wordAt := func(i int) bool {
		if i >= len(rest) {
			return false
		}
		r, _ := utf8.DecodeRuneInString(rest[i:])
		return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	for i, r := range rest {
		if i == 0 || r == '\n' {
			if r == '\n' {
				return "", false
			}
			continue
		}
		for _, tail := range []string{"; mesh mode is off", " Mesh mode is off"} {
			if strings.HasPrefix(rest[i:], tail) && !wordAt(i+len(tail)) && (tail[0] == ';' || rest[i-1] == '.') {
				return rest[:i], true
			}
		}
	}
	return "", false
}

func evOf(line string) any {
	v, err := loadsPy([]byte(line))
	if err != nil {
		return nil
	}
	return get(v, "ev")
}

// meshOffWhy is amdx's MESH_OFF_WHY: the codes that have words of their own.
var meshOffWhy = map[string]bool{"openssl_unusable": true}

// stopCodeRE is a mesh_stopped event's code (_cell_diag_mesh_off).
var stopCodeRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// codeOf is the code a reason starts with ("<code>: <words>").
func codeOf(reason string) string { return strings.SplitN(reason, ":", 2)[0] }

// MeshOffCode is the end of amdx's _cell_mesh_stopped: the code of a cell whose mesh never started (it has no peer
// view, only its log), when that code has words of its own; else "".
func MeshOffCode(name string) string {
	off, _ := meshOff(name)
	reason, _ := get(off, "reason").(string)
	if code := codeOf(reason); meshOffWhy[code] {
		return code
	}
	return ""
}

var diagMovedOSNames = map[string]string{
	"linux":   "Linux",
	"wsl":     "WSL",
	"windows": "Windows",
	"macos":   "macOS",
	"darwin":  "macOS",
}

func diagMovedOSShown(v any) string {
	if s, ok := v.(string); ok {
		if name, found := diagMovedOSNames[strings.ToLower(s)]; found {
			return name
		}
	}
	return "an unknown system"
}

func diagMovedDateShown(v any) string {
	if s, ok := v.(string); ok && strings.HasSuffix(s, "Z") {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t.UTC().Format("2006-01-02")
		}
	}
	return "recently"
}

// diagOffFixFor formats the fix for a cell off its mesh, using moved_away metadata ({at, os}) when known.
func diagOffFixFor(reason, log any, moved cli.Obj) string {
	r := ""
	if truthy(reason) {
		r = pyStr(reason)
	}
	switch code := codeOf(r); {
	case code == "client_update_required":
		return cli.Format(cli.DiagFixUpdateText, "prog", cli.Prog)
	case code == "cell_moved":
		return cli.DiagOffThisCellText + cli.Format(cli.CellsMovedAwayText,
			"os", diagMovedOSShown(get(moved, "os")),
			"date", diagMovedDateShown(get(moved, "at")))
	case meshOffWhy[code]:
		return cli.Format(cli.DiagOffOpenSSLText, "log", pyStr(log))
	}
	return cli.Format(cli.DiagOffOtherText, "log", pyStr(log))
}

// diagOffFix is amdx's _cell_diag_off_fix: what to do for a cell off its mesh when no more specific fix is known.
func diagOffFix(reason, log any) string {
	return diagOffFixFor(reason, log, nil)
}

// markBefore is amdx's _cell_diag_before: whether a start mark's UTC time is before the event time t (seconds).
func markBefore(mark string, t any) bool {
	at, err := time.Parse("2006-01-02T15:04:05Z", mark)
	sec, ok := num(t)
	return err == nil && ok && float64(at.Unix()) < sec
}

// logLines is a log's last diagLogRead bytes as stripped-later lines; none when it can't be read.
func logLines(path string) []string {
	data, _, err := readTail(path, diagLogRead)
	if err != nil {
		return nil
	}
	return pySplitlines(pyjson.DecodeReplace(data))
}

// launchedStop is the end of amdx's _cell_diag_mesh_off: a launched cell's proxy writes the event to proxy.log
// (`stop`) and the reason to proxy.stderr.log. attached: the last attached start's time ("" none).
func launchedStop(name, stop, attached string, marked bool) cli.Obj {
	ev, err := loadsPy([]byte(stop))
	if err != nil || marked && !markBefore(attached, get(ev, "t")) { // started attached since: an old reason
		return nil
	}
	code, _ := get(ev, "code").(string)
	if !stopCodeRE.MatchString(code) {
		return nil
	}
	log := filepath.Join(stateDir(name), "proxy.stderr.log")
	reason := code
	if eq(get(ev, "source"), "proxy") { // a registry's own words stay out (#2080): an agent reads this too
		said := ""
		for _, ln := range logLines(log) {
			if m, ok := meshOffMatch(pyStrip(ln)); ok {
				said = m
			}
		}
		if codeOf(said) == code {
			reason = runes(cli.ScrubServerText(noticeClean(said)), 400)
		}
	}
	return cli.Obj{{K: "reason", V: reason}, {K: "fix", V: meshOffFix(reason)}, {K: "trace", V: []any{}}, {K: "log", V: log}}
}

// meshOffFix is amdx's _mesh_off_fix.
func meshOffFix(reason string) any {
	if !strings.HasPrefix(reason, "openssl:") || strings.Contains(reason, "Install OpenSSL 3") ||
		strings.Contains(reason, "brew install python openssl@3") || strings.Contains(reason, "Run the a4sx installer again") {
		return nil
	}
	switch {
	case cli.Win():
		// the generated text keeps the Python source's escaped backslashes (\\): the value has one each
		return strings.ReplaceAll(cli.MeshOffFixWinText, `\\`, `\`)
	case isMac:
		return cli.MeshOffFixMacText
	}
	return cli.MeshOffFixOtherText
}

// meshOff is amdx's _cell_diag_mesh_off; event: found by a launched cell's mesh_stopped event.
func meshOff(name string) (found cli.Obj, event bool) {
	paths := []string{filepath.Join(stateDir(name), "proxy.log")}
	rows := cellsNamed(name)
	var kept []cli.Cell
	for _, c := range rows {
		d, err := ccattach.Dir()
		if err != nil {
			break
		}
		kept = append(kept, c)
		paths = append(paths, filepath.Join(ccattach.ProxyDirOf(d, c.InstanceID), "proxy.log"))
	}
	var stop, attached string
	marked := false
	for pi, path := range paths {
		lines := logLines(path)
		for i, line := range lines {
			ls := pyStrip(line)
			if pi == 0 && strings.HasPrefix(ls, "{") && strings.Contains(ls, `"ev"`) {
				switch ev := evOf(ls); {
				case eq(ev, "start"), eq(ev, "mesh_up"), eq(ev, "stop"):
					stop = ""
				case eq(ev, "mesh_stopped"):
					stop = ls
				}
			} else if strings.HasSuffix(ls, " "+startMark) {
				attached, marked = strings.SplitN(ls, " ", 2)[0], true
			}
			if strings.HasSuffix(ls, " "+startMark) || (strings.HasPrefix(ls, "{") && strings.Contains(ls, `"ev"`) &&
				(eq(evOf(ls), "start") || eq(evOf(ls), "mesh_up"))) {
				found = nil
				continue
			}
			if m, ok := meshOffMatch(ls); ok {
				reason := runes(cli.ScrubServerText(noticeClean(m)), 400)
				trace := []any{}
				for j := i + 1; j < len(lines) && j < i+12; j++ {
					t := lines[j]
					if !strings.HasPrefix(t, "ipc-proxy:   ") {
						break
					}
					trace = append(trace, runes(cli.ScrubServerText(noticeClean(t[len("ipc-proxy:   "):])), 300))
				}
				found = cli.Obj{{K: "reason", V: reason}, {K: "fix", V: meshOffFix(reason)}, {K: "trace", V: trace},
					{K: "log", V: path}}
			} else if found != nil && meshUpRE.MatchString(ls) {
				found = nil
			}
		}
	}
	if stop != "" && found == nil {
		found = launchedStop(name, stop, attached, marked)
		event = found != nil
	}
	if found != nil {
		for _, c := range kept {
			r := ccattach.Status(ccattach.ProxyState(c.InstanceID), nil, 2*time.Second)
			if r != nil && eq(get(r, "mesh"), "up") {
				return nil, false
			}
		}
	}
	return found, event
}

// runningCells is cli.RunningCells (a test puts its own).
var runningCells = cli.RunningCells

// runningProxies is amdx's _cell_diag_running and the live read of _cell_diag_collect: the instance ids whose ipc-proxy
// runs, known by pid AND start time. One that can't be read isn't in it: not running is never concluded from this.
func runningProxies(name string) map[string]bool {
	out := map[string]bool{}
	for _, c := range cellsNamed(name) {
		if ccattach.ProxyState(c.InstanceID) != nil {
			out[c.InstanceID] = true
		}
	}
	for _, r := range runningCells() {
		out[r.InstanceID] = true
	}
	return out
}

// attachUnsure is amdx's _cell_diag_attach_unsure: the attached cell's state file is there, but whether its proxy runs
// can't be read from it.
func attachUnsure(d, iid string) bool {
	path := filepath.Join(d, "cells", iid+".json")
	if _, err := os.Lstat(path); err != nil {
		return false // a proxy that ends takes it away
	}
	pid, ok := strictInt(get(ccattach.Read(path), "pid"))
	if !ok {
		return true
	}
	_, err := procStart(int(pid))
	return err != nil && ahPidAlive(pid, nil)
}

// procStart is pf.ProcStart (a test puts its own).
var procStart = pf.ProcStart

// attachDown is amdx's _cell_diag_attach_down. running: where a proxy of the cell runs, a launched one too: an ended
// chat's proxy is no news there.
func attachDown(name string, running map[string]bool) cli.Obj {
	for _, c := range cellsNamed(name) {
		if running[c.InstanceID] || ccattach.Stopped(c.InstanceID) {
			continue
		}
		d, err := ccattach.Dir()
		if err != nil {
			continue
		}
		if attachUnsure(d, c.InstanceID) {
			continue
		}
		path := filepath.Join(ccattach.ProxyDirOf(d, c.InstanceID), "proxy.log")
		data, _, err := readTail(path, 8192)
		if err != nil {
			continue
		}
		lines := pySplitlines(pyjson.DecodeReplace(data))
		last := -1
		for i, x := range lines {
			if strings.HasSuffix(strings.TrimRightFunc(x, isPySpace), " "+startMark) {
				last = i
			}
		}
		if last >= 0 {
			lines = lines[last+1:]
		}
		for i := len(lines) - 1; i >= 0; i-- {
			if pyStrip(lines[i]) != "" {
				return cli.Obj{{K: "reason", V: runes(cli.ScrubServerText(noticeClean(lines[i])), 400)}, {K: "log", V: path}}
			}
		}
	}
	return nil
}

func isPySpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

// noticesKept is amdx's _cca_notices_kept(cell).
func noticesKept(cell string) []any {
	var out []any
	eachNotice(func(c, at any, text string) {
		if c == nil || eq(c, cell) {
			out = append(out, cli.Obj{{K: "at", V: at}, {K: "text", V: text}})
		}
	})
	return out
}

func eachNotice(do func(cell, at any, text string)) {
	doc := readJSONObj(filepath.Join(ccattach.Root(), "notices.json"))
	for _, r := range asList(or(get(doc, "notices"), []any{})) {
		if t, ok := get(r, "text").(string); ok && isObj(r) {
			do(get(r, "cell"), get(r, "at"), t)
		}
	}
}

// noticeLine is amdx's _cell_diag_notice.
func noticeLine(at any, text string) string {
	pre := ""
	if truthy(at) {
		pre = show(at, 24) + " "
	}
	return pre + cli.Show(text, 4096)
}

// allNotices is amdx's _cell_diag_all_notices: `cell diagnose` without a name on a computer with several cells.
func allNotices(names []string) []string {
	var out []string
	eachNotice(func(c, at any, text string) {
		if c == nil {
			out = append(out, noticeLine(at, text))
		}
	})
	for _, n := range names {
		eachNotice(func(c, at any, text string) {
			if c != nil && eq(c, n) {
				out = append(out, "«"+cli.Show(n, 64)+"» "+noticeLine(at, text))
			}
		})
	}
	return out
}

// storePython is amdx's _cell_diag_store_python (Windows only).
func storePython() any {
	if !cli.Win() {
		return nil
	}
	rec := readJSONObj(filepath.Join(cli.StateHome(), cli.BrandSlug, "claude-code-plugin", "a4sx-install.json"))
	py, _ := get(rec, "python").(string)
	if py != "" && pyStoreRE.MatchString(strings.ReplaceAll(py, "/", `\`)) {
		return cli.Format(cli.CCATextStorePy, "exe", py, "domain", cli.PublicDomain)
	}
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		local = filepath.Join(cli.Home(), "AppData", "Local")
	}
	pkgs := filepath.Join(local, "Packages")
	ents, err := os.ReadDir(pkgs)
	if err != nil {
		return nil
	}
	type md struct {
		t time.Time
		d string
	}
	var ds []md
	for _, e := range ents {
		if !strings.HasPrefix(strings.ToLower(e.Name()), "pythonsoftwarefoundation.python") {
			continue
		}
		d := filepath.Join(pkgs, e.Name(), "LocalCache", "Local", cli.BrandSlug)
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			ds = append(ds, md{fi.ModTime(), d})
		}
	}
	if len(ds) == 0 {
		return nil
	}
	sort.Slice(ds, func(i, j int) bool {
		if !ds[i].t.Equal(ds[j].t) {
			return ds[i].t.After(ds[j].t)
		}
		return ds[i].d > ds[j].d
	})
	pkg := strings.SplitN(ds[0].d, string(os.PathSeparator)+"LocalCache", 2)[0]
	return cli.Format(cli.CCATextStorePy, "exe", pkg, "domain", cli.PublicDomain)
}

// keyDoc is one (mesh id, peers.json, deliveries.json) of _cell_diag_key_docs.
type keyDoc struct {
	mid    string
	pv, dv cli.Obj
}

// keyDocs is amdx's _cell_diag_key_docs.
func keyDocs(name string) []keyDoc {
	base := filepath.Join(keyRoot(), name, "mesh")
	ents, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var mids []string
	for _, e := range ents {
		if cli.MeshIDRE.MatchString(e.Name()) {
			mids = append(mids, e.Name())
		}
	}
	sort.Strings(mids)
	var out []keyDoc
	for _, mid := range mids {
		d := filepath.Join(base, mid)
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() || !ownedPrivate(d, fi, 0o077) {
			continue
		}
		var docs [2]cli.Obj
		for i, fn := range []string{"peers.json", "deliveries.json"} {
			raw, err := readSmall(filepath.Join(d, fn))
			if err != nil {
				continue
			}
			v, err := loadsPy(raw)
			if err != nil {
				continue
			}
			if o, ok := v.(cli.Obj); ok && pyjson.EqInt(get(o, "v"), 1) && eq(get(o, "mesh_id"), mid) {
				docs[i] = o
			}
		}
		out = append(out, keyDoc{mid, docs[0], docs[1]})
	}
	return out
}

// diagKex is amdx's _cell_diag_kex.
func diagKex(p any) cli.Obj {
	k, ok := get(p, "kex").(string)
	if !ok || !kexValues[k] {
		return nil
	}
	out := cli.Obj{{K: "kex", V: k}}
	if g, ok := get(p, "kex_group").(string); ok && groupRE.MatchString(g) {
		out = append(out, pyjson.KV{K: "kex_group", V: g})
	}
	if (k == "hybrid" || k == "pq") && !has(out, "kex_group") {
		out = out.Set("kex", "unknown")
	}
	for _, f := range []string{"kex_policy", "kex_via", "kex_prepend"} {
		if isTrue(get(p, f)) {
			out = append(out, pyjson.KV{K: f, V: true})
		}
	}
	return out
}

// diagPublish is amdx's _cell_diag_publish.
func diagPublish(p any) any {
	o, ok := p.(cli.Obj)
	if !ok {
		return nil
	}
	out := cli.Obj{}
	for _, kv := range o {
		if !codeRE.MatchString(kv.K) {
			continue
		}
		v := kv.V
		n, isInt := pyInt(v)
		_, isBool := v.(bool)
		switch {
		case isBool || (isInt && n >= 0 && n < 1<<40):
			out = out.Set(kv.K, v)
		case kv.K == "clock_skew_s" && isInt && n >= -(1<<30) && n <= 1<<30:
			out = out.Set(kv.K, v)
		default:
			if s, ok := v.(string); ok {
				if diagValue("code", s) != nil {
					out = out.Set(kv.K, v)
				}
			} else if l, ok := v.([]any); ok {
				keep := []any{}
				for i, x := range l {
					if i >= 16 {
						break
					}
					if s, ok := x.(string); ok && diagValue("code", s) != nil {
						keep = append(keep, s)
					}
				}
				out = out.Set(kv.K, keep)
			}
		}
	}
	return out
}

// blocksLines is amdx's _cell_diag_blocks: what the cell's running proxy says about the person's blocks (its blocks.json).
func blocksLines(name string) []any {
	raw, err := cli.ReadSmall(filepath.Join(stateDir(name), proxy.BlocksNotesFile))
	if err != nil {
		return nil
	}
	d, ok := pyjson.LoadsObject([]byte(raw))
	if !ok || !pyjson.EqInt(d["v"], 1) || !ahPidAlive(d["pid"], nil) {
		return nil
	}
	lines, _ := d["lines"].([]any)
	var out []any
	for _, x := range lines[:min(len(lines), 64)] {
		if s, ok := x.(string); ok {
			if r := []rune(s); len(r) > 4096 {
				s = string(r[:4096])
			}
			out = append(out, s)
		}
	}
	return out
}

// toolAnswers is amdx's _cell_diag_tool_answers: {n, day} when it is today's (UTC), else nil.
func toolAnswers(v any) cli.Obj {
	n, ok := strictInt(get(v, "n"))
	if !isObj(v) || !ok || n <= 0 || n > 9999 || !eq(get(v, "day"), time.Now().UTC().Format("2006-01-02")) {
		return nil
	}
	return cli.Obj{{K: "n", V: n}, {K: "day", V: get(v, "day")}}
}

var herdrRestoreKeys = map[string]bool{"pending": true, "registered": true, "not_supported": true, "not_taken": true,
	"masked": true}

// diagHerdr is amdx's _cell_diag_herdr.
func diagHerdr(h any) cli.Obj {
	if !isObj(h) || !truthy(get(h, "pane")) {
		return nil
	}
	var restore any
	if r, ok := get(h, "restore").(string); ok && herdrRestoreKeys[r] {
		restore = r
	}
	out := cli.Obj{{K: "pane", V: diagValue("code", get(h, "pane"))}, {K: "restore", V: restore}}
	if v, ok := get(h, "version").([]any); ok && len(v) == 3 {
		good := true
		for _, x := range v {
			n, ok := strictInt(x)
			if diagValue("int", x) == nil || !ok || n >= 10000 {
				good = false
			}
		}
		if good {
			out = append(out, pyjson.KV{K: "version", V: append([]any{}, v...)})
		}
	}
	if c := diagValue("code", get(h, "claim")); c != nil {
		out = append(out, pyjson.KV{K: "claim", V: c})
	}
	if get(out, "pane") == nil {
		return nil
	}
	return out
}

// collect is amdx's _cell_diag_collect(name, launch) with the proxy log's tail read live.
func collect(name string, launch cli.Obj) cli.Obj {
	log := logTail(filepath.Join(stateDir(name), "proxy.log"))
	agyInfo := agyCellInfo(name)
	if agyInfo.isAgy {
		if root := ccattach.Root(); root != "" {
			for _, iid := range agyInfo.iids {
				log.scanFile(filepath.Join(ccattach.ProxyDirOf(root, iid), "proxy.log"))
			}
		}
	}
	off, offEvent := meshOff(name)
	var down cli.Obj
	running := runningProxies(name)
	if off == nil {
		down = attachDown(name, running)
	}
	notices := noticesKept(name)
	store := storePython()
	movedByIID := map[string]cli.Obj{}
	var movedOnly cli.Obj
	movedCount := 0
	for _, c := range cellsNamed(name) {
		if c.MovedAway != nil {
			movedByIID[c.InstanceID] = c.MovedAway
			movedOnly = c.MovedAway
			movedCount++
		}
	}
	meshes := []any{}
	for _, kd := range keyDocs(name) {
		pv, dv := kd.pv, kd.dv
		rows := []any{}
		rl := asList(or(get(dv, "rows"), []any{}))
		if len(rl) > diagRowsKeep {
			rl = rl[len(rl)-diagRowsKeep:]
		}
		for _, r := range rl {
			if !isObj(r) {
				continue
			}
			at := diagValue("int", get(r, "at"))
			if at == nil || at == int64(0) {
				at = 0
			}
			dir := "in"
			if eq(get(r, "dir"), "out") {
				dir = "out"
			}
			row := cli.Obj{{K: "at", V: at}, {K: "dir", V: dir}}
			for _, f := range [][2]string{{"peer", "id"}, {"peer_id", "id"}, {"msg_id", "id"}, {"status", "code"},
				{"reason", "code"}} {
				if v := diagValue(f[1], get(r, f[0])); v != nil {
					row = append(row, pyjson.KV{K: f[0], V: v})
				}
			}
			rows = append(rows, row)
		}
		talked := map[string]bool{}
		for _, r := range rows {
			for _, k := range []string{"peer", "peer_id"} {
				if s, ok := get(r, k).(string); ok && s != "" {
					talked[s] = true
				}
			}
		}
		peers, others := []any{}, 0
		pl := asList(or(get(pv, "peers"), []any{}))
		if len(pl) > 1000 {
			pl = pl[:1000]
		}
		for _, p := range pl {
			if !isObj(p) {
				continue
			}
			pname, iid := diagValue("id", get(p, "name")), diagValue("id", get(p, "instance_id"))
			path := diagValue("code", get(p, "path"))
			mayIn, mayOut := isTrue(get(p, "may_in")), isTrue(get(p, "may_out"))
			ps, _ := pname.(string)
			is, _ := iid.(string)
			if path != nil || mayIn || mayOut || (ps != "" && talked[ps]) || (is != "" && talked[is]) {
				e := cli.Obj{{K: "name", V: pname}, {K: "instance_id", V: iid}, {K: "link", V: path},
					{K: "lan", V: isTrue(get(p, "lan"))}}
				if path != nil {
					e = append(e, diagKex(p)...)
				}
				if aid, ok := get(p, "aid").(string); ok && aidRE.MatchString(aid) {
					e = append(e, pyjson.KV{K: "aid", V: aid})
				}
				if has(p, "may_in") {
					e = append(e, pyjson.KV{K: "may_in", V: mayIn}, pyjson.KV{K: "may_out", V: mayOut})
				}
				peers = append(peers, e)
			} else {
				others++
			}
		}
		var iid any
		for _, d := range []cli.Obj{pv, dv} {
			if d != nil && truthy(get(d, "instance_id")) {
				iid = diagValue("id", get(d, "instance_id"))
				break
			}
		}
		tsOr := func(d cli.Obj) any {
			if t, ok := parseTS(get(d, "at")); ok && t != 0 { // 1970-01-01T00:00:00Z is 0.0: falsy in Python
				return get(d, "at")
			}
			return nil
		}
		own, _ := iid.(string)
		m := cli.Obj{{K: "mesh_id", V: kd.mid}, {K: "instance_id", V: iid}, {K: "proxy_running", V: running[own]},
			{K: "peers_at", V: tsOr(pv)}, {K: "deliveries_at", V: tsOr(dv)}}
		tk := "traffic"
		if eq(get(pv, "policy_mode"), "grants") {
			tk = "traffic_legacy"
		}
		m = append(m, pyjson.KV{K: tk, V: diagValue("code", get(pv, "traffic"))},
			pyjson.KV{K: "policy_mode", V: diagValue("code", get(pv, "policy_mode"))},
			pyjson.KV{K: "list_fresh", V: diagValue("bool", get(pv, "list_fresh"))},
			pyjson.KV{K: "list_at", V: diagValue("int", get(pv, "list_at"))},
			pyjson.KV{K: "mesh_status", V: diagValue("code", get(pv, "mesh_status"))},
			pyjson.KV{K: "registry", V: diagValue("code", get(pv, "registry"))},
			pyjson.KV{K: "registry_at", V: diagValue("int", get(pv, "registry_at"))},
			pyjson.KV{K: "registered", V: diagValue("bool", get(pv, "registered"))},
			pyjson.KV{K: "rules", V: diagValue("code", get(pv, "rules"))},
			pyjson.KV{K: "publish", V: diagPublish(get(pv, "publish"))},
			pyjson.KV{K: "peers", V: peers}, pyjson.KV{K: "other_sessions", V: others},
			pyjson.KV{K: "deliveries", V: rows})
		if h := diagValue("code", get(dv, "harness")); h != nil {
			m = append(m, pyjson.KV{K: "harness", V: h})
		}
		if ta := toolAnswers(get(dv, "tool_answers")); ta != nil {
			m = append(m, pyjson.KV{K: "tool_answers", V: ta})
		}
		if eq(get(get(m, "publish"), "mesh_stopped"), "cell_moved") {
			if mv := movedByIID[own]; mv != nil {
				m = append(m, pyjson.KV{K: "moved_away", V: mv})
			}
		}
		meshes = append(meshes, m)
	}
	known := map[string]bool{}
	for _, m := range meshes {
		for _, p := range asList(get(m, "peers")) {
			for _, k := range []string{"name", "instance_id"} {
				if truthy(get(p, k)) {
					known[key(get(p, k))] = true
				}
			}
		}
		for _, r := range asList(get(m, "deliveries")) {
			for _, k := range []string{"peer", "peer_id"} {
				if truthy(get(r, k)) {
					known[key(get(r, k))] = true
				}
			}
		}
	}
	errs := []any{}
	for _, e := range log.errors {
		o := cli.Obj{}
		for _, kv := range asObj(e) {
			if (kv.K != "peer" && kv.K != "name") || known[key(kv.V)] {
				o = append(o, kv)
			}
		}
		errs = append(errs, o)
	}
	keep := cli.Obj{}
	for _, k := range []string{"cell", "mesh_id", "mesh_name", "tier", "inbound_hint"} {
		if s, ok := get(launch, k).(string); ok && diagValue("id", s) != nil {
			keep = append(keep, pyjson.KV{K: k, V: s})
		}
	}
	if lmode, ok := get(launch, "launch_mode").(cli.Obj); ok {
		o := cli.Obj{}
		for _, kv := range lmode {
			if _, isB := kv.V.(bool); isB && (kv.K == "permission_bypass" || kv.K == "auto_allow_ipc") {
				o = o.Set(kv.K, kv.V)
			}
		}
		keep = append(keep, pyjson.KV{K: "launch_mode", V: o})
	}
	if _, ok := pyInt(get(launch, "proxy_exit")); ok {
		keep = append(keep, pyjson.KV{K: "proxy_exit", V: get(launch, "proxy_exit")})
	}
	if h := diagHerdr(get(launch, "herdr")); h != nil {
		keep = append(keep, pyjson.KV{K: "herdr", V: h})
	}
	var rules any
	if log.rules != nil {
		rules = log.rules
	}
	if reason, _ := get(off, "reason").(string); offEvent && !strings.HasPrefix(reason, "openssl_unusable") {
		for _, m := range meshes {
			if truthy(get(get(m, "publish"), "mesh_stopped")) {
				off = nil // said with its mesh, below
				break
			}
		}
	}
	doc := cli.Obj{{K: "v", V: 1}, {K: "agent", V: name}, {K: "cli", V: cli.Version},
		{K: "at", V: time.Now().UTC().Format("2006-01-02T15:04:05Z")}, {K: "launch", V: keep}, {K: "meshes", V: meshes},
		{K: "rules", V: rules}, {K: "errors", V: errs}}
	if off != nil {
		if reason, _ := get(off, "reason").(string); codeOf(reason) == "cell_moved" && movedCount == 1 && movedOnly != nil {
			off = off.Set("moved_away", movedOnly)
		}
		doc = append(doc, pyjson.KV{K: "mesh_off", V: off})
	}
	if down != nil {
		doc = append(doc, pyjson.KV{K: "proxy_down", V: down})
	}
	if len(notices) > 0 {
		doc = append(doc, pyjson.KV{K: "notices", V: notices})
	}
	if blocks := blocksLines(name); len(blocks) > 0 {
		doc = append(doc, pyjson.KV{K: "blocks", V: blocks})
	}
	if store != nil {
		doc = append(doc, pyjson.KV{K: "store_python", V: store})
	}
	if mc := missingInstalledCLIDiag(); mc != nil {
		doc = append(doc, pyjson.KV{K: "missing_a4sx_exe", V: mc})
	}
	if wp := winSockPathDiag(); wp != nil {
		doc = append(doc, pyjson.KV{K: "win_sock_path", V: wp})
	}
	if bindingHasNoHarness(name) {
		doc = append(doc, pyjson.KV{K: "binding_no_harness", V: true})
	}
	if agyStartedOutsideHost(name) {
		doc = append(doc, pyjson.KV{K: "agy_outside_host", V: true})
	}
	if agyWaitingForConversation(name) {
		doc = append(doc, pyjson.KV{K: "agy_waiting_for_conversation", V: true})
	}
	if agy := agyDiag(agyInfo, errs); agy != nil {
		doc = append(doc, pyjson.KV{K: "antigravity", V: agy})
	}
	if mh := pullMCPHarnessDiag(name); mh != nil {
		doc = append(doc, pyjson.KV{K: "mcp_harness", V: mh})
	} else if cd := claudeDesktopDiag(name); cd != nil {
		doc = append(doc, pyjson.KV{K: "claude_desktop", V: cd})
	}
	return doc
}

// Overridable in tests so Linux/WSL tests can exercise Windows missing-a4sx.exe and socket-path diagnostics.
var (
	diagGOOSFunc               = func() string { return runtime.GOOS }
	diagInstallDirFunc         = install.DefaultInstallDir
	diagIslandFunc             = cli.Island
	diagWinSockPathRefusalFunc = cli.WinSockPathRefusal
)

// winSockPathDiag reports when the Windows AF_UNIX socket path for ipc-proxy would exceed pf.SockPathMax
// (107 bytes, i.e. 45 bytes for the default profile path), reusing cli.WinSockPathRefusal verbatim.
func winSockPathDiag() cli.Obj {
	if diagGOOSFunc() != "windows" {
		return nil
	}
	isl, _ := diagIslandFunc()
	err := diagWinSockPathRefusalFunc(isl, pf.SockPathMax)
	if err == nil {
		return nil
	}
	return cli.Obj{
		{K: "message", V: err.Error()},
	}
}

type diagInstallManifest struct {
	V          int      `json:"v"`
	InstallDir string   `json:"install_dir"`
	ExePath    string   `json:"exe_path"`
	Files      []string `json:"files"`
}

func sameCleanPathWin(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

func manifestListsFileWin(files []string, dir, want string) bool {
	for _, f := range files {
		fTrim := strings.TrimSpace(f)
		if fTrim == "" {
			continue
		}
		if sameCleanPathWin(fTrim, want) {
			return true
		}
		if !filepath.IsAbs(fTrim) && filepath.Base(fTrim) == fTrim && sameCleanPathWin(filepath.Join(dir, fTrim), want) {
			return true
		}
	}
	return false
}

// missingInstalledCLIDiag reports when a4sx.exe is missing from an installed Windows folder
// (an install-manifest.json exists for that folder, but a4sx.exe is gone).
func missingInstalledCLIDiag() cli.Obj {
	if diagGOOSFunc() != "windows" {
		return nil
	}
	dir, err := diagInstallDirFunc()
	if err != nil || strings.TrimSpace(dir) == "" || !filepath.IsAbs(dir) {
		return nil
	}
	cleanDir := filepath.Clean(dir)
	fi, err := os.Lstat(cleanDir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(cleanDir) {
		return nil
	}
	manifestPath := filepath.Join(cleanDir, install.ManifestFileName)
	const maxManifestBytes = 1 << 20
	mf, err := openRegular(manifestPath)
	if err != nil {
		return nil
	}
	mfi, err := mf.Stat()
	if err != nil || !mfi.Mode().IsRegular() || mfi.Size() <= 0 || mfi.Size() > maxManifestBytes {
		_ = mf.Close()
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(mf, maxManifestBytes+1))
	_ = mf.Close()
	if err != nil || len(raw) == 0 || len(raw) > maxManifestBytes {
		return nil
	}
	var m diagInstallManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&m); err != nil {
		return nil
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil
	}
	if m.V != install.ManifestVersion || !sameCleanPathWin(m.InstallDir, cleanDir) {
		return nil
	}
	wantExe := filepath.Join(cleanDir, "a4sx.exe")
	if !sameCleanPathWin(m.ExePath, wantExe) || !manifestListsFileWin(m.Files, cleanDir, wantExe) {
		return nil
	}
	if _, err := os.Lstat(wantExe); os.IsNotExist(err) {
		return cli.Obj{
			{K: "install_dir", V: cleanDir},
			{K: "exe_path", V: wantExe},
			{K: "message", V: MissingA4sxExeNotice},
		}
	}
	return nil
}

// cdCheckStatusFunc is overridable in tests so Linux/WSL tests can exercise Claude Desktop diagnostics.
var cdCheckStatusFunc = cdplugin.CheckStatus

// pullMCPCheckStatusFunc is overridable in tests so tests can exercise pull-only MCP plugin status checks.
var pullMCPCheckStatusFunc = func(harness, stateDir, homeDir string) (mcpplugin.Status, error) {
	if harness == mcpplugin.HarnessCursor {
		return cursorplugin.Status(cursorplugin.StatusOpts{StateDir: stateDir, HomeDir: homeDir})
	}
	return mcpplugin.CheckHarnessStatus(mcpplugin.HarnessStatusOpts{
		Harness:  harness,
		StateDir: stateDir,
		HomeDir:  homeDir,
	})
}

// pullMCPCellInfo inspects stored keys, newest bindings.json entry, live ProxyState, and MCP inbox
// files for cellName, returning its instance IDs, its resolved non-Claude-Desktop pull-only harness
// (one of cursor/codex/opencode/chatgpt/grok, or ""), and whether it belongs to Claude Desktop / generic mcp-attach.
func pullMCPCellInfo(cellName string) (iids []string, pullHarness string, isCD bool) {
	seen := map[string]bool{}
	addIID := func(iid string) {
		if iid != "" && !seen[iid] {
			seen[iid] = true
			iids = append(iids, iid)
		}
	}
	livePull := ""
	liveCD := false
	liveGenericMCP := false
	inspectState := func(st cli.Obj) {
		if st == nil || !isTrue(get(st, "mcp_attach")) {
			return
		}
		hd := strings.TrimSpace(cli.GetStr(st, "harness_display"))
		if canon, ok := mcpplugin.NormalizePullHarness(hd); ok {
			livePull = canon
		} else if hd == cli.ClaudeDesktopHarness {
			liveCD = true
		} else {
			liveGenericMCP = true
		}
	}
	for _, c := range cellsNamed(cellName) {
		addIID(c.InstanceID)
		inspectState(ccattach.ProxyState(c.InstanceID))
	}
	for _, kd := range keyDocs(cellName) {
		addIID(cli.GetStr(kd, "instance_id"))
	}
	root := ccattach.Root()
	bestBindSID := ""
	var bestBindSeq int64 = -1
	var bestBind cli.Obj
	if root != "" {
		b := ccattach.ReadBindings(root)
		for _, kv := range b.Sessions {
			entry, ok := kv.V.(cli.Obj)
			if !ok {
				continue
			}
			iid := cli.GetStr(entry, "instance_id")
			cname := cli.GetStr(entry, "cell")
			if !(iid != "" && seen[iid]) && cname != cellName {
				continue
			}
			addIID(iid)
			var seq int64
			if s, ok := pyInt(get(entry, "seq")); ok {
				seq = s
			}
			if bestBind == nil || seq > bestBindSeq || (seq == bestBindSeq && kv.K > bestBindSID) {
				bestBind, bestBindSeq, bestBindSID = entry, seq, kv.K
			}
		}
		if ents, err := os.ReadDir(filepath.Join(root, "cells")); err == nil {
			for _, e := range ents {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
					continue
				}
				iid := strings.TrimSuffix(e.Name(), ".json")
				st := ccattach.ProxyStateInDir(root, iid)
				if st != nil && cli.GetStr(st, "cell") == cellName && isTrue(get(st, "mcp_attach")) {
					addIID(iid)
					inspectState(st)
				}
			}
		}
	}
	bindPull := ""
	bindCD := false
	bindGenericMCP := false
	if bestBind != nil {
		h := strings.TrimSpace(cli.GetStr(bestBind, "harness"))
		pk := strings.TrimSpace(cli.GetStr(bestBind, "proxy_kind"))
		if canon, ok := mcpplugin.NormalizePullHarness(h); ok {
			bindPull = canon
		} else if h == cli.ClaudeDesktopHarness {
			bindCD = true
		} else if h == cli.MCPAttachHarness || h == "mcp_attach" || pk == cli.MCPAttachHarness {
			bindGenericMCP = true
		}
	}
	// Live mcp-attach proxy harness_display wins when present; otherwise use the newest binding.
	if livePull != "" {
		return iids, livePull, false
	}
	if liveCD {
		return iids, "", true
	}
	if bindPull != "" {
		return iids, bindPull, false
	}
	if bindCD || bindGenericMCP || liveGenericMCP {
		return iids, "", true
	}
	inboxDir := proxy.MCPInboxDir(cli.StateHome())
	if inboxDir != "" {
		for _, iid := range iids {
			if fi, err := os.Lstat(filepath.Join(inboxDir, iid+".json")); err == nil && fi.Mode().IsRegular() {
				return iids, "", true
			}
		}
	}
	return iids, "", false
}

func pullMCPHarnessDiag(cellName string) cli.Obj {
	iids, pullHarness, _ := pullMCPCellInfo(cellName)
	if pullHarness == "" {
		return nil
	}
	stateDir := cli.StateHome()
	inboxTotal, inboxUnread := 0, 0
	inboxDir := proxy.MCPInboxDir(stateDir)
	if inboxDir != "" {
		for _, iid := range iids {
			if box, err := proxy.NewMCPInbox(inboxDir, iid); err == nil {
				if tot, unr, serr := box.Stats(); serr == nil {
					inboxTotal += tot
					inboxUnread += unr
				}
			}
		}
	}
	st, err := pullMCPCheckStatusFunc(pullHarness, stateDir, cli.Home())
	if err != nil {
		return cli.Obj{
			{K: "harness", V: pullHarness},
			{K: "wake_mode", V: "pull_only"},
			{K: "inbox_total", V: inboxTotal},
			{K: "inbox_unread", V: inboxUnread},
		}
	}
	issues := make([]any, 0, len(st.Issues))
	for _, iss := range st.Issues {
		issues = append(issues, iss)
	}
	envNames := make([]any, 0, len(st.EnvNames))
	for _, n := range st.EnvNames {
		envNames = append(envNames, n)
	}
	out := cli.Obj{
		{K: "harness", V: pullHarness},
		{K: "wake_mode", V: "pull_only"},
		{K: "config_path", V: st.ConfigPath},
		{K: "config_exists", V: st.ConfigExists},
		{K: "config_valid_json", V: st.ConfigValidJSON},
		{K: "symlink_detected", V: st.SymlinkDetected},
		{K: "entry_present", V: st.EntryPresent},
		{K: "command_path", V: st.CommandPath},
		{K: "command_matches_current_exe", V: st.CommandMatchesCurrentEx},
		{K: "command_sha256_matches", V: st.CommandSHA256Matches},
		{K: "args_valid", V: st.ArgsValid},
		{K: "zero_secrets_ok", V: st.ZeroSecretsOK},
		{K: "manifest_present", V: st.ManifestPresent},
		{K: "recorded_exe", V: st.RecordedExe},
		{K: "config_digest_matches", V: st.ConfigDigestMatches},
		{K: "issues", V: issues},
		{K: "inbox_total", V: inboxTotal},
		{K: "inbox_unread", V: inboxUnread},
	}
	if len(envNames) > 0 {
		out = append(out, cli.Obj{{K: "env_names", V: envNames}}...)
	}
	return out
}

func claudeDesktopCellIIDs(cellName string) ([]string, bool) {
	iids, pullHarness, isCD := pullMCPCellInfo(cellName)
	if pullHarness != "" {
		return iids, false
	}
	return iids, isCD
}

func claudeDesktopDiag(cellName string) cli.Obj {
	iids, isCD := claudeDesktopCellIIDs(cellName)
	stateDir := cli.StateHome()
	hasInstallRec := false
	if recPath, _, err := cdplugin.ResolveInstallRecordPath(stateDir); err == nil {
		if fi, serr := os.Lstat(recPath); serr == nil && fi.Mode().IsRegular() {
			hasInstallRec = true
		}
	}
	if !isCD && !hasInstallRec {
		return nil
	}
	inboxTotal, inboxUnread := 0, 0
	inboxDir := proxy.MCPInboxDir(stateDir)
	if inboxDir != "" {
		for _, iid := range iids {
			if box, err := proxy.NewMCPInbox(inboxDir, iid); err == nil {
				if tot, unr, serr := box.Stats(); serr == nil {
					inboxTotal += tot
					inboxUnread += unr
				}
			}
		}
	}
	st, err := cdCheckStatusFunc(cdplugin.StatusOpts{StateDir: stateDir})
	if err != nil {
		if !isCD {
			return nil
		}
		return cli.Obj{
			{K: "inbox_total", V: inboxTotal},
			{K: "inbox_unread", V: inboxUnread},
		}
	}
	issues := make([]any, 0, len(st.Issues))
	for _, iss := range st.Issues {
		issues = append(issues, iss)
	}
	envNames := make([]any, 0, len(st.EnvNames))
	for _, n := range st.EnvNames {
		envNames = append(envNames, n)
	}
	riskyEnv := make([]any, 0, len(st.RiskyEnv))
	for _, n := range st.RiskyEnv {
		riskyEnv = append(riskyEnv, n)
	}
	out := cli.Obj{
		{K: "config_path", V: st.ConfigPath},
		{K: "config_exists", V: st.ConfigExists},
		{K: "config_valid_json", V: st.ConfigValidJSON},
		{K: "symlink_detected", V: st.SymlinkDetected},
		{K: "entry_present", V: st.EntryPresent},
		{K: "command_path", V: st.CommandPath},
		{K: "command_matches_current_exe", V: st.CommandMatchesCurrentEx},
		{K: "command_sha256_matches", V: st.CommandSHA256Matches},
		{K: "args_valid", V: st.ArgsValid},
		{K: "zero_secrets_ok", V: st.ZeroSecretsOK},
		{K: "install_record_present", V: st.InstallRecordPresent},
		{K: "recorded_exe", V: st.RecordedExe},
		{K: "config_digest_matches", V: st.ConfigDigestMatches},
		{K: "issues", V: issues},
		{K: "inbox_total", V: inboxTotal},
		{K: "inbox_unread", V: inboxUnread},
	}
	if len(envNames) > 0 {
		out = append(out, cli.Obj{{K: "env_names", V: envNames}}...)
	}
	if len(riskyEnv) > 0 {
		out = append(out, cli.Obj{{K: "risky_env", V: riskyEnv}}...)
	}
	return out
}

// agyCheckStatusFunc is overridable in tests so tests can exercise Antigravity plugin diagnostics.
var agyCheckStatusFunc = agyplugin.CheckStatus

type agyCellDetails struct {
	iids              []string
	isAgy             bool
	hasPushReady      bool
	pushReady         bool
	hasConvBound      bool
	conversationBound bool
}

func agyCellInfo(cellName string) agyCellDetails {
	var out agyCellDetails
	seen := map[string]bool{}
	addIID := func(iid string) {
		if iid != "" && !seen[iid] {
			seen[iid] = true
			out.iids = append(out.iids, iid)
		}
	}
	inspectState := func(st cli.Obj) {
		if st == nil || !isTrue(get(st, "agy_attach")) {
			return
		}
		out.isAgy = true
		if pr, ok := get(st, "push_ready").(bool); ok && !out.hasPushReady {
			out.hasPushReady, out.pushReady = true, pr
		}
		if r := ccattach.Status(st, nil, 2*time.Second); r != nil && isTrue(get(r, "agy_attach")) {
			if pr, ok := get(r, "push_ready").(bool); ok {
				out.hasPushReady, out.pushReady = true, pr
			}
			if cb, ok := get(r, "conversation_bound").(bool); ok {
				out.hasConvBound, out.conversationBound = true, cb
			}
		}
	}
	for _, c := range cellsNamed(cellName) {
		addIID(c.InstanceID)
		inspectState(ccattach.ProxyState(c.InstanceID))
	}
	for _, kd := range keyDocs(cellName) {
		addIID(cli.GetStr(kd, "instance_id"))
	}
	root := ccattach.Root()
	if root != "" {
		b := ccattach.ReadBindings(root)
		for _, kv := range b.Sessions {
			entry, ok := kv.V.(cli.Obj)
			if !ok {
				continue
			}
			iid := cli.GetStr(entry, "instance_id")
			cname := cli.GetStr(entry, "cell")
			if !(iid != "" && seen[iid]) && cname != cellName {
				continue
			}
			addIID(iid)
			h := strings.TrimSpace(cli.GetStr(entry, "harness"))
			pk := strings.TrimSpace(cli.GetStr(entry, "proxy_kind"))
			if h == cli.AgyAttachHarness || h == "agy_attach" || pk == cli.AgyAttachHarness {
				out.isAgy = true
			}
		}
		if ents, err := os.ReadDir(filepath.Join(root, "cells")); err == nil {
			for _, e := range ents {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") || strings.HasSuffix(e.Name(), ".messages.json") {
					continue
				}
				iid := strings.TrimSuffix(e.Name(), ".json")
				st := ccattach.ProxyStateInDir(root, iid)
				if st != nil && cli.GetStr(st, "cell") == cellName && isTrue(get(st, "agy_attach")) {
					addIID(iid)
					inspectState(st)
				}
			}
		}
		for _, iid := range out.iids {
			storePath := agyattach.NewStore(root, iid).Path()
			if fi, err := os.Lstat(storePath); err == nil && fi.Mode().IsRegular() {
				out.isAgy = true
			}
		}
	}
	return out
}

func agyStoreMessageCount(attachDir string, iids []string) int {
	if attachDir == "" {
		return 0
	}
	total := 0
	for _, iid := range iids {
		storePath := agyattach.NewStore(attachDir, iid).Path()
		f, err := pf.OpenNoFollow(storePath, os.O_RDONLY, 0)
		if err != nil {
			continue
		}
		fi, statErr := f.Stat()
		var raw []byte
		if statErr == nil && fi.Mode().IsRegular() {
			raw, _ = io.ReadAll(io.LimitReader(f, agyattach.MaxStoredBytes+65536))
		}
		_ = f.Close()
		if len(raw) == 0 {
			continue
		}
		var doc struct {
			Messages []json.RawMessage `json:"messages"`
		}
		if json.Unmarshal(raw, &doc) == nil {
			total += len(doc.Messages)
		}
	}
	return total
}

func lastAgyPushOffReason(errs []any) string {
	last := ""
	for _, raw := range errs {
		o := asObj(raw)
		if !eq(get(o, "ev"), "agy_push_off") {
			continue
		}
		if r, ok := get(o, "reason").(string); ok && r != "" {
			last = r
		}
	}
	return last
}

func agyWakeModeForOS(goos string) string {
	if goos == "windows" || goos == "linux" {
		return "auto"
	}
	return "pull_only"
}

func agyDiag(info agyCellDetails, errs []any) cli.Obj {
	if !info.isAgy {
		return nil
	}
	storeCount := agyStoreMessageCount(ccattach.Root(), info.iids)
	pushOffReason := lastAgyPushOffReason(errs)

	appendAttachFields := func(out cli.Obj) cli.Obj {
		out = append(out, pyjson.KV{K: "wake_mode", V: agyWakeModeForOS(runtime.GOOS)})
		if info.hasPushReady {
			out = append(out, pyjson.KV{K: "push_ready", V: info.pushReady})
		}
		if info.hasConvBound {
			out = append(out, pyjson.KV{K: "conversation_bound", V: info.conversationBound})
		}
		if pushOffReason != "" {
			out = append(out, pyjson.KV{K: "last_push_off_reason", V: pushOffReason})
		}
		out = append(out, pyjson.KV{K: "store_messages", V: storeCount})
		return out
	}

	st, err := agyCheckStatusFunc(agyplugin.StatusOpts{HomeDir: cli.Home()})
	if err != nil {
		return appendAttachFields(cli.Obj{})
	}
	issues := make([]any, 0, len(st.Issues))
	for _, iss := range st.Issues {
		issues = append(issues, iss)
	}
	out := cli.Obj{
		{K: "plugin_dir", V: st.PluginDir},
		{K: "plugin_dir_exists", V: st.PluginDirExists},
		{K: "symlink_detected", V: st.SymlinkDetected},
		{K: "install_record_present", V: st.InstallRecordPresent},
		{K: "recorded_exe", V: st.RecordedExe},
		{K: "recorded_version", V: st.RecordedVersion},
		{K: "manifest_valid", V: st.ManifestValid},
		{K: "mcp_config_valid", V: st.MCPConfigValid},
		{K: "mcp_entry_present", V: st.MCPEntryPresent},
		{K: "mcp_command_path", V: st.MCPCommandPath},
		{K: "command_matches_current_exe", V: st.CommandMatchesCurrent},
		{K: "mcp_args_valid", V: st.MCPArgsValid},
		{K: "zero_secrets_ok", V: st.ZeroSecretsOK},
		{K: "hooks_valid", V: st.HooksValid},
		{K: "hooks_registered", V: st.HooksRegistered},
		{K: "files_digest_match", V: st.FilesDigestMatch},
		{K: "issues", V: issues},
	}
	return appendAttachFields(out)
}

// agyOutsideHostWindows gates the "started outside Antigravity" diagnosis to Windows only
// (overridden in tests so non-Windows hosts can exercise both branches).
var agyOutsideHostWindows = runtime.GOOS == "windows"

func agyStartedOutsideHost(cellName string) bool {
	if !agyOutsideHostWindows {
		return false
	}
	for _, c := range cellsNamed(cellName) {
		if st := ccattach.ProxyState(c.InstanceID); st != nil && isTrue(get(st, "agy_attach")) && isTrue(get(st, "push_env_missing")) && !isTrue(get(st, "push_ready")) {
			return true
		}
	}
	root := ccattach.Root()
	if root == "" {
		return false
	}
	ents, err := os.ReadDir(filepath.Join(root, "cells"))
	if err != nil {
		return false
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		iid := strings.TrimSuffix(e.Name(), ".json")
		st := ccattach.ProxyStateInDir(root, iid)
		if st != nil && cli.GetStr(st, "cell") == cellName && isTrue(get(st, "agy_attach")) && isTrue(get(st, "push_env_missing")) && !isTrue(get(st, "push_ready")) {
			return true
		}
	}
	return false
}

// agyWaitingForConversation reports whether cellName has a running agy-attach proxy
// that is waiting for a live Antigravity conversation to bind (§41.J.4).
func agyWaitingForConversation(cellName string) bool {
	check := func(st cli.Obj) (waiting, decided bool) {
		if st == nil || !isTrue(get(st, "agy_attach")) {
			return false, false
		}
		r := ccattach.Status(st, nil, 2*time.Second)
		if r == nil || !isTrue(get(r, "agy_attach")) {
			return false, false
		}
		if cb, ok := get(r, "conversation_bound").(bool); ok {
			return !cb, true
		}
		return false, false
	}
	for _, c := range cellsNamed(cellName) {
		if w, ok := check(ccattach.ProxyState(c.InstanceID)); ok {
			return w
		}
	}
	root := ccattach.Root()
	if root == "" {
		return false
	}
	ents, err := os.ReadDir(filepath.Join(root, "cells"))
	if err != nil {
		return false
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		iid := strings.TrimSuffix(e.Name(), ".json")
		st := ccattach.ProxyStateInDir(root, iid)
		if st != nil && cli.GetStr(st, "cell") == cellName {
			if w, ok := check(st); ok {
				return w
			}
		}
	}
	return false
}

func bindingHasNoHarness(cellName string) bool {
	root := ccattach.Root()
	if root == "" {
		return false
	}
	iids := map[string]bool{}
	for _, kd := range keyDocs(cellName) {
		if iid := cli.GetStr(kd, "instance_id"); iid != "" {
			iids[iid] = true
		}
	}
	b := ccattach.ReadBindings(root)
	var best cli.Obj
	var bestSeq int64 = -1
	for _, kv := range b.Sessions {
		entry, ok := kv.V.(cli.Obj)
		if !ok {
			continue
		}
		iid := cli.GetStr(entry, "instance_id")
		cname := cli.GetStr(entry, "cell")
		if !(iid != "" && iids[iid]) && cname != cellName {
			continue
		}
		var seq int64
		if s, ok := pyInt(get(entry, "seq")); ok {
			seq = s
		}
		if best == nil || seq > bestSeq {
			best, bestSeq = entry, seq
		}
	}
	// Claude Code's bindings never carry a harness: cc_entrypoint is its own mark, so nothing is missing there
	return best != nil && strings.TrimSpace(cli.GetStr(best, "harness")) == "" &&
		strings.TrimSpace(cli.GetStr(best, "cc_entrypoint")) == ""
}

// readNonblocking is amdx's _cell_diag_read_nonblocking: an object from a regular file of at most 4 MiB.
func readNonblocking(path string) cli.Obj {
	f, err := openRegular(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4<<20+1))
	if err != nil || len(b) > 4<<20 {
		return nil
	}
	v, err := loadsPy(b)
	if err != nil {
		return nil
	}
	o, _ := v.(cli.Obj)
	return o
}

// overlayName is amdx's _cell_diag_overlay_name.
func overlayName() (string, string) {
	ov := os.Getenv("CLAUDE_CONFIG_DIR")
	if ov == "" {
		return "", ""
	}
	base := realpath(filepath.Join(cli.StateHome(), cli.BrandSlug, "harness"))
	real := realpath(ov)
	parent, leaf := filepath.Dir(real), filepath.Base(real)
	if leaf != "claude" || filepath.Dir(parent) != base || !meshNameRE.MatchString(filepath.Base(parent)) {
		return "", ""
	}
	return real, filepath.Base(parent)
}

// snapshot is amdx's _cell_diag_snapshot: (the snapshot, the agent name) inside a cell.
func snapshot() (cli.Obj, string) {
	ov, name := overlayName()
	if ov == "" {
		return nil, ""
	}
	raw, err := readSmall(filepath.Join(ov, diagFile))
	if err != nil {
		return nil, name
	}
	v, err := loadsPy(raw)
	doc, ok := v.(cli.Obj)
	if err != nil || !ok || !pyjson.EqInt(get(doc, "v"), 1) || !eq(get(doc, "agent"), name) {
		return nil, name
	}
	if _, ok := get(doc, "meshes").([]any); !ok {
		return nil, name
	}
	return doc, name
}

// hostAgents is amdx's _cell_diag_host_agents.
func hostAgents() []string {
	ents, err := os.ReadDir(keyRoot())
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		if meshNameRE.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		if len(keyDocs(n)) > 0 {
			out = append(out, n)
		}
	}
	return out
}

// Diagnose is `cell diagnose [PEER] [--cell NAME] [--json]` (amdx's cmd_cell_diagnose): this cell's mesh state and
// recent delivery outcomes, read-only. Inside a cell: the launcher's snapshot; elsewhere: the same, collected live.
func Diagnose(s cli.Streams, argv []string) (int, error) {
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " cell diagnose", Bools: []string{"--json"}, Vals: []string{"--cell"},
		Pos: []string{"peer?"}}, argv)
	if err != nil {
		return 0, err
	}
	var peer any
	if p := a.P("peer"); p != nil {
		v := *p
		if i := strings.LastIndex(v, "@"); i >= 0 {
			v = v[:i]
		}
		if !idRE.MatchString(v) {
			return 0, cli.Exit(fmt.Sprintf(cli.DiagBadPeerText, cli.Prog, cli.PyRepr(cli.Clean(v, 64))))
		}
		peer = v
	}
	diagErr = s
	inCell := os.Getenv(sessionEnv) == "1"
	var doc cli.Obj
	if inCell {
		var name string
		doc, name = snapshot()
		if name == "" {
			return 0, refuse(cli.Format(cli.CellTextDiagNotInCell, "prog", cli.Prog))
		}
		if doc == nil {
			return 0, refuse(cli.Format(cli.CellTextDiagNoSnapshot, "prog", cli.Prog, "s", fmt.Sprint(diagEveryS),
				"cell", name))
		}
	} else {
		var name string
		if c := a.Val("--cell"); c != nil {
			splitCell, _, serr := cli.SplitCellAtMesh(*c, "")
			if serr != nil {
				return 0, serr
			}
			name = splitCell
		} else {
			names := hostAgents()
			if len(names) != 1 {
				if peer == nil && !a.Bool("--json") && len(names) > 0 {
					if said := allNotices(names); len(said) > 0 {
						s.Println(strings.Join(said, "\n"))
						s.Println(cli.Format(cli.CellTextDiagAllNotices, "prog", cli.Prog, "names", strings.Join(names, ", ")))
						return 0, nil
					}
				}
				list := cli.DiagNoKeyCellsText
				if len(names) > 0 {
					list = strings.Join(names, ", ")
				}
				return 0, refuse(cli.Format(cli.CellTextDiagNoCell, "prog", cli.Prog, "names", list))
			}
			name = names[0]
		}
		if !meshNameRE.MatchString(name) {
			return 0, cli.Exit(fmt.Sprintf(cli.CheckNameText, cli.Prog, cli.DiagCellNameWhat, cli.PyRepr(cli.Clean(name, 64))))
		}
		var launch cli.Obj
		snap := readNonblocking(filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", name, "claude", diagFile))
		if sat, ok := parseTS(get(snap, "at")); ok && sat != 0 && math.Abs(now()-sat) <= diagStaleS {
			launch, _ = get(snap, "launch").(cli.Obj)
		}
		doc = collect(name, launch)
		// the report reads the document as JSON gives it back (the snapshot's form)
		v, _ := loadsPy([]byte(cli.DumpsPy(doc, -1)))
		doc = v.(cli.Obj)
	}
	var age any
	if at, ok := parseTS(get(doc, "at")); inCell && ok && at != 0 {
		age = int64(now() - at)
	}
	if a.Bool("--json") {
		s.Println(cli.DumpsPy(cli.Obj{{K: "v", V: 1}, {K: "peer", V: peer}, {K: "age_s", V: age},
			{K: "diagnosis", V: doc}}, 2))
		return 0, nil
	}
	lines := report(doc, peer, inCell)
	if n, ok := age.(int64); ok && n > diagStaleS {
		lines = append(lines[:1], append([]string{cli.Format(cli.CellTextDiagStale, "age", fmt.Sprint(n))},
			lines[1:]...)...)
	}
	s.Println(strings.Join(lines, "\n"))
	return 0, nil
}
