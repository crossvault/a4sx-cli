package ccplugin

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/meshmcp"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact"
)

// PluginVersion is stamped into plugin manifests and MCP serverInfo.
// Overridable via -ldflags "-X github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin.PluginVersion=..."
// (and automatically synced from main.version in cmd/a4sx-ipc-proxy). Never generated into texts_gen.go (S1).
var PluginVersion = "0.0.0-dev"

// StartProxyFunc starts a down attached cell's ipc-proxy detached.
// Defaults to a clean no-op in M2a; M2b wires `ccplugin.StartProxyFunc = attachcmd.StartForHook` from cmd/a4sx.
var StartProxyFunc = func(string) {}

// StartProxyFailed says whether the last StartProxyFunc call failed for a reason it knows (`cell attach` says it).
// cmd/a4sx wires attachcmd.StartFailed.
var StartProxyFailed = func() bool { return false }

const (
	maxAttachFileSize = 1 << 20
	maxSessionRegs    = 512
	endLockWait       = 300 * time.Millisecond
	lockPollInterval  = 20 * time.Millisecond
	modesDirName      = "modes"
	noticesFileName   = "notices.json"
	noticesKeep       = 5
	hookStatusTimeout = 300 * time.Millisecond
)

var (
	idRe       = regexp.MustCompile(`\A[A-Za-z0-9._-]{1,128}\z`)
	iidRe      = regexp.MustCompile(`\Ains_[A-Za-z0-9]{1,64}\z`)
	meshIDRe   = regexp.MustCompile(`\Amsh_[A-Za-z0-9]{1,64}\z`)
	hex64Re    = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
	cellNameRe = regexp.MustCompile(`\A[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?\z`)
	validSrc   = map[string]bool{
		"startup": true, "resume": true, "compact": true,
		"clear": true, "fork": true, "day0": true,
	}
	validPermMode = map[string]bool{
		"default": true, "plan": true, "acceptEdits": true,
		"auto": true, "dontAsk": true, "bypassPermissions": true,
	}
)

// StateHome returns $XDG_STATE_HOME or the OS default state home (matching amdx._state_home).
func StateHome() string {
	if v := os.Getenv("XDG_STATE_HOME"); v != "" {
		return v
	}
	if runtime.GOOS == "windows" {
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			return v
		}
		if h, err := os.UserHomeDir(); err == nil && h != "" {
			return filepath.Join(h, "AppData", "Local")
		}
		return ""
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return filepath.Join(h, ".local", "state")
	}
	return ""
}

// AttachRoot returns <state_home>/a4sx/attach without creating it.
func AttachRoot() string {
	sh := StateHome()
	if sh == "" {
		return ""
	}
	return filepath.Join(sh, "a4sx", "attach")
}

// EnsureAttachDir ensures <state_home>/a4sx/attach and <attach>/modes exist as real private dirs
// without following symlinks (B1, matching Python _cca_dir / _ipc_secure_dir).
func EnsureAttachDir() (string, error) {
	sh := StateHome()
	if sh == "" {
		return "", errors.New("no_state_home")
	}
	if fi, err := os.Stat(sh); err != nil || !fi.IsDir() {
		if err := pf.MkdirAllPrivate(sh); err != nil {
			return "", err
		}
	}
	d := filepath.Join(sh, "a4sx", "attach")
	if err := pf.SecureDir(d, sh); err != nil {
		return "", err
	}
	modes := filepath.Join(d, modesDirName)
	if err := pf.SecureDir(modes, sh); err != nil {
		return "", err
	}
	return d, nil
}

// UserClaudeDir returns the absolute path to $CLAUDE_CONFIG_DIR or ~/.claude.
func UserClaudeDir() string {
	d := os.Getenv("CLAUDE_CONFIG_DIR")
	if d == "" {
		if h, err := os.UserHomeDir(); err == nil && h != "" {
			d = filepath.Join(h, ".claude")
		}
	}
	if d == "" {
		return ""
	}
	if abs, err := filepath.Abs(d); err == nil {
		return abs
	}
	return d
}

// fmtText replaces Python-style {key} placeholders with values.
func fmtText(tmpl string, kv ...string) string {
	pairs := make([]string, 0, len(kv))
	for i := 0; i+1 < len(kv); i += 2 {
		pairs = append(pairs, "{"+kv[i]+"}", kv[i+1])
	}
	return strings.NewReplacer(pairs...).Replace(tmpl)
}

func meshClean(v any, maxLen int) string {
	s, _ := v.(string)
	if s == "" {
		return ""
	}
	var b strings.Builder
	prevSpace := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cc, r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if unicode.IsSpace(r) {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if maxLen > 0 && len(runes) > maxLen {
		return string(runes[:maxLen])
	}
	return out
}

func meshLabel(b map[string]any) string {
	if s := strField(b, "mesh_name"); s != "" {
		return meshClean(s, 64)
	}
	return meshClean(strField(b, "mesh_id"), 64)
}

func strField(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	s, _ := m[k].(string)
	return s
}

func nowISO() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05Z")
}

func readAttachJSON(path string) map[string]any {
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAttachFileSize+1))
	if err != nil || len(raw) > maxAttachFileSize {
		return nil
	}
	m, _ := pyjson.LoadsObject(raw)
	return m
}

func writeAttachJSON(path string, obj any) error {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := path + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	return fsx.WritePrivateReplace(tmp, path, pyjson.Compact(obj))
}

func writePrivateBytes(path string, data []byte) error {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := path + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	return fsx.WritePrivateReplace(tmp, path, string(data))
}

// withAttachLock acquires attach.lock. When wait <= 0 it blocks until acquired (N4, matching Python _CcaLock(d)).
func withAttachLock(dir string, wait time.Duration, fn func() error) error {
	f, err := pf.OpenNoFollow(filepath.Join(dir, "attach.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	var deadline time.Time
	if wait > 0 {
		deadline = time.Now().Add(wait)
	}
	for {
		err := pf.LockNB(f.Fd())
		if err == nil {
			break
		}
		if !errors.Is(err, pf.ErrLocked) {
			return err
		}
		if wait > 0 && time.Now().After(deadline) {
			return err
		}
		time.Sleep(lockPollInterval)
	}
	return fn()
}

type sessionReg struct {
	pid    int
	start  string
	sid    string
	seq    int64
	fork   bool
	record map[string]any
}

type sessionsDoc struct {
	seq  int64
	regs []sessionReg
}

type bindingsDoc struct {
	seq      int64
	sessions map[string]map[string]any
}

func loadSessionsDoc(dir string) sessionsDoc {
	s := readAttachJSON(filepath.Join(dir, "sessions.json"))
	doc := sessionsDoc{}
	if s == nil {
		return doc
	}
	if _, isBool := s["seq"].(bool); !isBool {
		if q, ok := pyjson.Int(s["seq"]); ok {
			doc.seq = q
		}
	}
	list, _ := s["regs"].([]any)
	for _, x := range list {
		r, _ := x.(map[string]any)
		if r == nil {
			continue
		}
		if _, b := r["host_pid"].(bool); b {
			continue
		}
		if _, b := r["seq"].(bool); b {
			continue
		}
		pid, okP := pyjson.Int(r["host_pid"])
		start, okSt := r["proc_start"].(string)
		sid, okID := r["session_id"].(string)
		seq, okQ := pyjson.Int(r["seq"])
		if okP && okSt && okID && okQ {
			fk, _ := r["fork"].(bool)
			doc.regs = append(doc.regs, sessionReg{
				pid: int(pid), start: start, sid: sid, seq: seq, fork: fk, record: r,
			})
		}
	}
	return doc
}

func saveSessionsDoc(dir string, doc sessionsDoc) error {
	regs := make([]any, 0, len(doc.regs))
	for _, r := range doc.regs {
		regs = append(regs, r.record)
	}
	return writeAttachJSON(filepath.Join(dir, "sessions.json"), pyjson.Obj{
		{K: "v", V: 1},
		{K: "seq", V: doc.seq},
		{K: "regs", V: regs},
	})
}

func loadBindingsDoc(dir string) bindingsDoc {
	b := readAttachJSON(filepath.Join(dir, "bindings.json"))
	doc := bindingsDoc{sessions: map[string]map[string]any{}}
	if b == nil {
		return doc
	}
	if _, isBool := b["seq"].(bool); !isBool {
		if q, ok := pyjson.Int(b["seq"]); ok {
			doc.seq = q
		}
	}
	sm, _ := b["sessions"].(map[string]any)
	for k, v := range sm {
		m, _ := v.(map[string]any)
		if m == nil {
			continue
		}
		if _, isBool := m["seq"].(bool); isBool {
			continue
		}
		if _, okIID := m["instance_id"].(string); !okIID {
			continue
		}
		if _, okQ := pyjson.Int(m["seq"]); !okQ {
			continue
		}
		doc.sessions[k] = m
	}
	return doc
}

func saveBindingsDoc(dir string, doc bindingsDoc) error {
	sm := make(map[string]any, len(doc.sessions))
	for k, v := range doc.sessions {
		sm[k] = v
	}
	return writeAttachJSON(filepath.Join(dir, "bindings.json"), pyjson.Obj{
		{K: "v", V: 1},
		{K: "seq", V: doc.seq},
		{K: "sessions", V: sm},
	})
}

func nextSeq(sess *sessionsDoc, binds *bindingsDoc) int64 {
	var hi int64
	if sess.seq > hi {
		hi = sess.seq
	}
	if binds.seq > hi {
		hi = binds.seq
	}
	for _, r := range sess.regs {
		if r.seq > hi {
			hi = r.seq
		}
	}
	for _, b := range binds.sessions {
		if q, ok := pyjson.Int(b["seq"]); ok && q > hi {
			hi = q
		}
	}
	hi++
	sess.seq = hi
	binds.seq = hi
	return hi
}

func pruneSessions(sess *sessionsDoc) {
	live := map[HostIdentity]bool{}
	keep := make([]sessionReg, 0, len(sess.regs))
	for _, r := range sess.regs {
		k := HostIdentity{PID: r.pid, Start: r.start}
		ok, seen := live[k]
		if !seen {
			ok = ProcLive(r.pid, r.start)
			live[k] = ok
		}
		if ok {
			keep = append(keep, r)
		}
	}
	if len(keep) > maxSessionRegs {
		keep = keep[len(keep)-maxSessionRegs:]
	}
	sess.regs = keep
}

func resolveFromDocs(sess sessionsDoc, binds bindingsDoc, host HostIdentity) (string, map[string]any, bool) {
	if !host.Valid() {
		return "", nil, false
	}
	var best *sessionReg
	for i := range sess.regs {
		r := &sess.regs[i]
		if r.pid == host.PID && r.start == host.Start {
			if best == nil || r.seq > best.seq {
				best = r
			}
		}
	}
	if best == nil {
		return "", nil, false
	}
	b, ok := binds.sessions[best.sid]
	if !ok || b == nil {
		return "", nil, false
	}
	bSeq, _ := pyjson.Int(b["seq"])
	if best.fork && bSeq <= best.seq {
		return "", nil, false
	}
	return best.sid, b, true
}

// resolveBinding is _cca_binding: unbound always in a launched cell, which is no other cell, whatever an older a4sx
// bound it to.
func resolveBinding(host HostIdentity) (string, map[string]any, bool) {
	if !host.Valid() || findLaunchCell(host) != nil {
		return "", nil, false
	}
	d := AttachRoot()
	if d == "" {
		return "", nil, false
	}
	return resolveFromDocs(loadSessionsDoc(d), loadBindingsDoc(d), host)
}

func resolveSessionID(host HostIdentity) string {
	if !host.Valid() {
		return ""
	}
	d := AttachRoot()
	if d == "" {
		return ""
	}
	sess := loadSessionsDoc(d)
	var best *sessionReg
	for i := range sess.regs {
		r := &sess.regs[i]
		if r.pid == host.PID && r.start == host.Start {
			if best == nil || r.seq > best.seq {
				best = r
			}
		}
	}
	if best == nil {
		return ""
	}
	return best.sid
}

// loadStoredCell looks up instance_id in <state_home>/a4sx/cells.json (matching Python _cca_entry / _mesh_cells_list(write=False)):
// requires cells.json to be a private regular file AND the referenced key file on disk to exist as a private regular file (S2).
func loadStoredCell(iid string) map[string]any {
	if !iidRe.MatchString(iid) {
		return nil
	}
	sh := StateHome()
	if sh == "" {
		return nil
	}
	cellsPath := filepath.Join(sh, "a4sx", "cells.json")
	if !isPrivateRegularFile(cellsPath) {
		return nil
	}
	doc := readAttachJSON(cellsPath)
	cells, _ := doc["cells"].([]any)
	keyRoot := filepath.Join(sh, "a4sx", "keys")
	for _, x := range cells {
		c, ok := x.(map[string]any)
		if !ok || strField(c, "instance_id") != iid {
			continue
		}
		keyRef := strField(c, "key")
		if keyRef == "" {
			name := strField(c, "name")
			mid := strField(c, "mesh_id")
			if name != "" && meshIDRe.MatchString(mid) {
				keyRef = "cells/" + mid + "/" + name + ".key"
			}
		}
		if keyRef == "" || filepath.IsAbs(keyRef) || strings.Contains(keyRef, "..") {
			return nil
		}
		keyPath := filepath.Join(keyRoot, filepath.FromSlash(keyRef))
		if !isPrivateRegularFile(keyPath) {
			return nil
		}
		out := make(map[string]any, len(c)+1)
		for k, v := range c {
			out[k] = v
		}
		out["path"] = keyPath
		return out
	}
	return nil
}

// realPath resolves symlinks along the longest existing prefix of p (matching Python os.path.realpath, S3).
func realPath(p string) string {
	clean := filepath.Clean(p)
	if r, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(r)
	}
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, r)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func sameDir(a, b string) bool {
	if a == "" || b == "" || !filepath.IsAbs(a) || !filepath.IsAbs(b) {
		return false
	}
	return realPath(a) == realPath(b)
}

func parseMacStartSeconds(s string) (int64, bool) {
	fields := strings.Fields(s)
	if len(fields) != 5 {
		return 0, false
	}
	t, err := time.Parse("Mon Jan 2 15:04:05 2006", strings.Join(fields, " "))
	if err != nil {
		return 0, false
	}
	return t.Unix(), true
}

// startMatches implements Python's _cca_start_matches (S3): tolerant on Windows (FILETIME vs .NET ticks)
// and macOS (whitespace, epoch seconds/ms, quarter-hour timezone shifts within 14h).
func startMatches(recorded, actual, goos string) bool {
	r := strings.TrimSpace(recorded)
	a := strings.TrimSpace(actual)
	if r == "" || a == "" || a == "0" {
		return false
	}
	if goos == "windows" {
		if r == a {
			return true
		}
		ri, err1 := strconv.ParseInt(r, 10, 64)
		ai, err2 := strconv.ParseInt(a, 10, 64)
		if err1 != nil || err2 != nil {
			return false
		}
		const thresh int64 = 300000000000000000
		return (ri > thresh) != (ai > thresh)
	}
	if r == a {
		return true
	}
	if goos != "darwin" {
		return false
	}
	if strings.Join(strings.Fields(r), " ") == strings.Join(strings.Fields(a), " ") {
		return true
	}
	ta, okA := parseMacStartSeconds(a)
	if !okA {
		return false
	}
	if ri, err := strconv.ParseInt(r, 10, 64); err == nil && ri >= 0 {
		secs := float64(ri)
		if ri > 100000000000 {
			secs = float64(ri) / 1000.0
		}
		diff := secs - float64(ta)
		if diff < 0 {
			diff = -diff
		}
		return diff < 1.0
	}
	tr, okR := parseMacStartSeconds(r)
	if !okR {
		return false
	}
	d := tr - ta
	if d < 0 {
		d = -d
	}
	return d <= 14*3600 && d%900 == 0
}

func ccKind(host HostIdentity) map[string]string {
	if !host.Valid() {
		return nil
	}
	cfgd := UserClaudeDir()
	if cfgd == "" {
		return nil
	}
	rec := readAttachJSON(filepath.Join(cfgd, "sessions", strconv.Itoa(host.PID)+".json"))
	if rec == nil {
		return nil
	}
	matched := false
	for _, k := range []string{"procStart", "procStartFt"} {
		if v := strField(rec, k); v != "" && startMatches(v, host.Start, runtime.GOOS) {
			matched = true
			break
		}
	}
	if !matched {
		return nil
	}
	ep, okE := rec["entrypoint"].(string)
	kind, okK := rec["kind"].(string)
	if !okE || !okK {
		return nil
	}
	if len(ep) > 64 {
		ep = ep[:64]
	}
	if len(kind) > 64 {
		kind = kind[:64]
	}
	return map[string]string{"cc_entrypoint": ep, "cc_kind": kind}
}

func isDesktopChatMap(m map[string]any) bool {
	return m != nil && strField(m, "cc_entrypoint") == "claude-desktop" && strField(m, "cc_kind") == "interactive"
}

func isDesktopChatKind(m map[string]string) bool {
	return m != nil && m["cc_entrypoint"] == "claude-desktop" && m["cc_kind"] == "interactive"
}

type proxyState struct {
	InstanceID string
	Cell       string
	MeshID     string
	Port       int
	Token      string
}

func (p *proxyState) endpoint(host HostIdentity) meshmcp.Endpoint {
	ep := meshmcp.Endpoint{Port: p.Port, Token: p.Token}
	if host.Valid() {
		ep.Host = host.Header()
	}
	return ep
}

func loadProxyState(iid string) (*proxyState, bool) {
	if !iidRe.MatchString(iid) {
		return nil, false
	}
	d := AttachRoot()
	if d == "" {
		return nil, false
	}
	m := readAttachJSON(filepath.Join(d, "cells", iid+".json"))
	if m == nil || strField(m, "instance_id") != iid {
		return nil, false
	}
	port, okPort := pyjson.Int(m["port"])
	pid, okPid := pyjson.Int(m["pid"])
	tok := strField(m, "token")
	start := strField(m, "proc_start")
	if !okPort || port <= 0 || port > 65535 || !okPid || !hex64Re.MatchString(tok) || !ProcLive(int(pid), start) {
		return nil, false
	}
	return &proxyState{
		InstanceID: iid,
		Cell:       strField(m, "cell"),
		MeshID:     strField(m, "mesh_id"),
		Port:       int(port),
		Token:      tok,
	}, true
}

func queryStatus(st *proxyState, host HostIdentity, timeout time.Duration) map[string]any {
	if st == nil {
		return nil
	}
	cli := meshmcp.NewAttachClient(timeout)
	cli.MaxBodyBytes = 256 * 1024
	code, ans, err := cli.Status(st.endpoint(host))
	if err != nil || code != 200 || ans == nil {
		return nil
	}
	return ans
}

func meshWhy(r map[string]any) string {
	if r == nil || strField(r, "mesh") != "stopped" {
		return ""
	}
	why, _ := r["mesh_why"].(string)
	if w := meshClean(redact.Text(why), 500); w != "" {
		return w
	}
	return "stopped"
}

func earlyProg() string { return "a4sx" }

func cliProg() string {
	if len(os.Args) == 0 {
		return "a4sx"
	}
	cand := strings.ToLower(filepath.Base(strings.ReplaceAll(os.Args[0], "\\", "/")))
	for _, ext := range []string{".py", ".exe", ".cmd", ".bat"} {
		cand = strings.TrimSuffix(cand, ext)
	}
	if cand == "amdx" {
		return "amdx"
	}
	return "a4sx"
}

// resolveExePath resolves the binary path using EvalSymlinks (never PATH lookup; S1 / the review).
func resolveExePath(override string) string {
	exe := override
	if exe == "" {
		if p, err := os.Executable(); err == nil {
			exe = p
		} else if len(os.Args) > 0 {
			exe = os.Args[0]
		}
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	if runtime.GOOS == "windows" {
		exe = strings.ReplaceAll(exe, "\\", "/")
	}
	return exe
}

func watchCommand(exeOverride string) string {
	return `"` + resolveExePath(exeOverride) + `" cc-plugin watch`
}

func formatInt(n int) string { return strconv.Itoa(n) }
