// Package ccattach is the Go a4sx CLI's attach store (§41.I, M2b): the folder A = <state>/a4sx/attach where a Claude
// Code session's registrations (sessions.json), the session→cell bindings (bindings.json), the attached cells'
// proxy states (cells/<iid>.json), the claim statuses (claims/) and the mode hook's files (modes/) live, with the
// rules cli/amdx.py's _cca_* functions keep: one lock (attach.lock) around every read-modify-write, the shared seq
// counter, dead registrations pruned, the claude process found by walking up from this one, latest bind wins.
//
// M2b owns this package; the plugin's hooks (M2a) import it for their registrations.
package ccattach

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	dirName  = "attach"
	modesDir = "modes"
	fileMax  = 1 << 20
	hostHops = 16
	regsMax  = 512
	hostPkg  = "@anthropic-ai/claude-code"
	ProxyDir = "p"
	stopFile = "stopped"
)

var (
	// IDRE is amdx's CCA_ID_RE (a session id); IIDRE its CCA_IID_RE.
	IDRE      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	IIDRE     = regexp.MustCompile(`^ins_[A-Za-z0-9]{1,64}$`)
	tokenRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostNames = map[string]bool{"claude": true, "claude.exe": true}
	sources   = map[string]bool{"startup": true, "resume": true, "compact": true, "clear": true, "fork": true, "day0": true}
)

// Root is amdx's _cca_root: <state>/a4sx/attach (not created).
func Root() string { return filepath.Join(cli.StateHome(), cli.BrandSlug, dirName) }

// Dir is amdx's _cca_dir: A, made or checked private below the state home (the modes folder in it too).
func Dir() (string, error) {
	home := cli.StateHome()
	if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
		if err := pf.MakedirsPrivate(home); err != nil {
			return "", err
		}
	}
	d := Root()
	if err := cli.EnsurePrivateDir(d, home); err != nil {
		return "", err
	}
	if err := cli.EnsurePrivateDir(filepath.Join(d, modesDir), home); err != nil {
		return "", err
	}
	return d, nil
}

// Lock is amdx's _CcaLock: attach.lock, held around every read-modify-write of sessions.json / bindings.json.
// wait < 0 blocks; otherwise it tries that long, then fails with pf.ErrLocked.
func Lock(d string, wait time.Duration) (*cli.FileLock, error) {
	p := filepath.Join(d, "attach.lock")
	if wait < 0 {
		return cli.Lock(p)
	}
	end := time.Now().Add(wait)
	for {
		l, err := cli.TryLock(p)
		if err == nil || !errors.Is(err, pf.ErrLocked) || time.Now().After(end) {
			return l, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Read is amdx's _cca_read: a JSON object from an attach file (a regular file, never through a link, at most
// 1 MiB), else nil.
func Read(path string) cli.Obj {
	raw, err := cli.ReadSmall(path)
	if err != nil || len(raw) > fileMax {
		return nil
	}
	v, err := cli.LoadsOrdered([]byte(raw))
	if err != nil {
		return nil
	}
	o, _ := v.(cli.Obj)
	return o
}

// Write is amdx's _cca_write: compact ASCII JSON, private (WritePrivate).
func Write(path string, obj cli.Obj) error {
	return cli.WritePrivate(path, []byte(pyjson.Compact(obj)))
}

// Now is amdx's _cca_now.
func Now() string { return time.Now().UTC().Format("2006-01-02T15:04:05Z") }

func intVal(v any) (int, bool) {
	if v == nil {
		return 0, false
	}
	if _, isBool := v.(bool); isBool {
		return 0, false
	}
	if n, ok := v.(interface{ Int64() (int64, error) }); ok {
		if s := v.(interface{ String() string }).String(); strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		i, err := n.Int64()
		return int(i), err == nil
	}
	if i, ok := v.(int); ok {
		return i, true
	}
	return 0, false
}

// Reg is one registration in sessions.json (its fields kept as read, in order).
type Reg = cli.Obj

// RegPid, RegStart, RegSID and RegSeq read a registration's checked fields.
func RegPid(r Reg) int      { v, _ := r.Get("host_pid"); n, _ := intVal(v); return n }
func RegStart(r Reg) string { return cli.GetStr(r, "proc_start") }
func RegSID(r Reg) string   { return cli.GetStr(r, "session_id") }
func RegSeq(r Reg) int      { v, _ := r.Get("seq"); n, _ := intVal(v); return n }

// Sessions is sessions.json as amdx's _cca_sessions reads it: the counter and the well-formed registrations.
type Sessions struct {
	Seq  int
	Regs []Reg
}

// Bindings is bindings.json as _cca_bindings reads it: the counter and the session→binding map (in file order).
type Bindings struct {
	Seq      int
	Sessions cli.Obj // session id → binding object
}

// ReadSessions is amdx's _cca_sessions.
func ReadSessions(d string) *Sessions {
	s := Read(filepath.Join(d, "sessions.json"))
	out := &Sessions{}
	if v, ok := s.Get("seq"); ok {
		out.Seq, _ = intVal(v)
	}
	rv, _ := s.Get("regs")
	arr, _ := rv.([]any)
	for _, x := range arr {
		r, ok := x.(cli.Obj)
		if !ok {
			continue
		}
		hp, _ := r.Get("host_pid")
		ps, _ := r.Get("proc_start")
		sid, _ := r.Get("session_id")
		sq, _ := r.Get("seq")
		_, hpOK := intVal(hp)
		_, psOK := ps.(string)
		_, sidOK := sid.(string)
		_, sqOK := intVal(sq)
		if hpOK && psOK && sidOK && sqOK {
			out.Regs = append(out.Regs, r)
		}
	}
	return out
}

// ReadBindings is amdx's _cca_bindings.
func ReadBindings(d string) *Bindings {
	b := Read(filepath.Join(d, "bindings.json"))
	out := &Bindings{Sessions: cli.Obj{}}
	if v, ok := b.Get("seq"); ok {
		out.Seq, _ = intVal(v)
	}
	sv, _ := b.Get("sessions")
	if so, ok := sv.(cli.Obj); ok {
		for _, kv := range so {
			v, ok := kv.V.(cli.Obj)
			if !ok {
				continue
			}
			iid, _ := v.Get("instance_id")
			sq, _ := v.Get("seq")
			_, iidOK := iid.(string)
			_, sqOK := intVal(sq)
			if iidOK && sqOK {
				out.Sessions = out.Sessions.Set(kv.K, v)
			}
		}
	}
	return out
}

// NewestBinding is the binding of cell iid with the highest seq (equal: the highest session id) among the sessions of
// bindings.json; "" and nil when it has none.
func NewestBinding(sessions cli.Obj, iid string) (sid string, b cli.Obj) {
	for _, kv := range sessions {
		o, ok := kv.V.(cli.Obj)
		if !ok || cli.GetStr(o, "instance_id") != iid {
			continue
		}
		if n, best := RegSeq(o), RegSeq(b); b == nil || n > best || (n == best && kv.K > sid) {
			sid, b = kv.K, o
		}
	}
	return sid, b
}

func (s *Sessions) obj() cli.Obj {
	regs := make([]any, len(s.Regs))
	for i, r := range s.Regs {
		regs[i] = r
	}
	return cli.Obj{{K: "v", V: 1}, {K: "seq", V: s.Seq}, {K: "regs", V: regs}}
}

func (b *Bindings) obj() cli.Obj {
	return cli.Obj{{K: "v", V: 1}, {K: "seq", V: b.Seq}, {K: "sessions", V: b.Sessions}}
}

// Get returns the binding of a session, or nil.
func (b *Bindings) Get(sid string) cli.Obj {
	v, ok := b.Sessions.Get(sid)
	if !ok {
		return nil
	}
	o, _ := v.(cli.Obj)
	return o
}

func (b *Bindings) del(sid string) {
	out := cli.Obj{}
	for _, kv := range b.Sessions {
		if kv.K != sid {
			out = append(out, kv)
		}
	}
	b.Sessions = out
}

// NextSeq is amdx's _cca_next_seq: the next number of the counter both files share.
func NextSeq(s *Sessions, b *Bindings) int {
	n := s.Seq
	if b.Seq > n {
		n = b.Seq
	}
	for _, r := range s.Regs {
		if q := RegSeq(r); q > n {
			n = q
		}
	}
	for _, kv := range b.Sessions {
		v, _ := kv.V.(cli.Obj).Get("seq")
		if q, _ := intVal(v); q > n {
			n = q
		}
	}
	n++
	s.Seq, b.Seq = n, n
	return n
}

// Live is amdx's _cca_live: the process pid runs and started at start.
func Live(pid int, start string) bool {
	f := cli.Proc(pid)
	return f != nil && f.Start == start
}

// Prune is amdx's _cca_prune: drop the registrations of processes that are gone; true when one went.
func Prune(s *Sessions) bool {
	type key struct {
		pid   int
		start string
	}
	live := map[key]bool{}
	var keep []Reg
	for _, r := range s.Regs {
		k := key{RegPid(r), RegStart(r)}
		v, ok := live[k]
		if !ok {
			v = Live(k.pid, k.start)
			live[k] = v
		}
		if v {
			keep = append(keep, r)
		}
	}
	if len(keep) > regsMax {
		keep = keep[len(keep)-regsMax:]
	}
	changed := len(keep) != len(s.Regs)
	s.Regs = keep
	return changed
}

// IsClaude is amdx's _cca_is_claude: argv is a claude process (its program's name, or the npm package in an arg).
func IsClaude(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	if hostNames[strings.ToLower(filepath.Base(strings.ReplaceAll(argv[0], `\`, "/")))] {
		return true
	}
	for _, a := range argv {
		if strings.Contains(strings.ReplaceAll(a, `\`, "/"), hostPkg) {
			return true
		}
	}
	return false
}

// Host is a claude process: its pid and its start as cli.Proc reads it.
type Host struct {
	Pid   int
	Start string
}

// FindHost is amdx's _cca_host: the nearest `claude` ancestor of this process (at most 16 parents up), or nil.
// A parent pid reused by a later process ends the walk; a claude process that isn't ours, or whose start can't be
// read, is no host.
func FindHost() *Host {
	pid := os.Getppid()
	childStart := ""
	haveChild := false
	minPid := 1
	if cli.Win() {
		minPid = 4
	}
	for i := 0; i < hostHops; i++ {
		if pid <= minPid {
			return nil
		}
		f := cli.Proc(pid)
		if f == nil {
			return nil
		}
		start := f.Start
		if haveChild && !cli.StartedAfter(childStart, start) {
			return nil
		}
		if IsClaude(f.Argv) {
			if !f.Mine || start == "" || start == "0" {
				return nil
			}
			return &Host{pid, start}
		}
		if f.PPid == pid {
			return nil
		}
		childStart, haveChild, pid = start, true, f.PPid
	}
	return nil
}

// Resolve is amdx's _cca_resolve (§2.2): the session of host and its binding, else ("", nil): unbound.
func Resolve(s *Sessions, b *Bindings, h *Host) (string, cli.Obj) {
	if h == nil || (cli.Win() && (h.Start == "" || h.Start == "0")) {
		return "", nil
	}
	var best Reg
	for _, r := range s.Regs {
		if RegPid(r) == h.Pid && RegStart(r) == h.Start && (best == nil || RegSeq(r) > RegSeq(best)) {
			best = r
		}
	}
	if best == nil {
		return "", nil
	}
	sid := RegSID(best)
	bd := b.Get(sid)
	if bd == nil {
		return "", nil
	}
	if fk, _ := best.Get("fork"); pyjson.IsTrue(fk) || truthy(fk) {
		v, _ := bd.Get("seq")
		if q, _ := intVal(v); q <= RegSeq(best) {
			return "", nil
		}
	}
	return sid, bd
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	}
	if n, ok := intVal(v); ok {
		return n != 0
	}
	return true
}

// SessionFor is amdx's _cca_session_for: the session id of host's latest registration, or "".
func SessionFor(h *Host) string {
	if h == nil {
		return ""
	}
	d, err := Dir()
	if err != nil {
		return ""
	}
	var best Reg
	for _, r := range ReadSessions(d).Regs {
		if RegPid(r) == h.Pid && RegStart(r) == h.Start && (best == nil || RegSeq(r) > RegSeq(best)) {
			best = r
		}
	}
	if best == nil {
		return ""
	}
	return RegSID(best)
}

// UserClaudeDir is amdx's _user_claude_dir: CLAUDE_CONFIG_DIR, else ~/.claude.
func UserClaudeDir() string {
	if v := os.Getenv("CLAUDE_CONFIG_DIR"); v != "" {
		return v
	}
	return filepath.Join(cli.Home(), ".claude")
}

// Register is amdx's _cca_register: append a registration of host for sessionID (locked; dead ones pruned first).
func Register(h *Host, sessionID, source, cwd string) error {
	return RegisterWithConfig(h, sessionID, source, cwd, "")
}

// RegisterWithConfig is amdx's _cca_register(..., cc_config=...): append a registration using ccConfig when non-empty.
func RegisterWithConfig(h *Host, sessionID, source, cwd, ccConfig string) error {
	if h == nil || !IDRE.MatchString(sessionID) {
		return errors.New("bad session id")
	}
	d, err := Dir()
	if err != nil {
		return err
	}
	l, err := Lock(d, -1)
	if err != nil {
		return err
	}
	defer l.Unlock()
	_, _, _, err = RegisterLockedWithConfig(d, h, sessionID, source, cwd, ccConfig)
	return err
}

// RegisterLockedWithConfig is RegisterLocked with an explicit target Claude config directory.
func RegisterLockedWithConfig(d string, h *Host, sessionID, source, cwd, ccConfig string) (*Sessions, *Bindings, Reg, error) {
	s, b := ReadSessions(d), ReadBindings(d)
	Prune(s)
	var prev Reg
	for _, r := range s.Regs {
		if RegPid(r) == h.Pid && RegStart(r) == h.Start && (prev == nil || RegSeq(r) > RegSeq(prev)) {
			prev = r
		}
	}
	src := source
	if !sources[src] {
		src = "startup"
	}
	seq := NextSeq(s, b)
	cfgDir := ccConfig
	if cfgDir == "" {
		cfgDir = UserClaudeDir()
	}
	if abs, err := filepath.Abs(cfgDir); err == nil {
		cfgDir = abs
	}
	s.Regs = append(s.Regs, Reg{{K: "host_pid", V: h.Pid}, {K: "proc_start", V: h.Start},
		{K: "session_id", V: sessionID}, {K: "source", V: src}, {K: "fork", V: src == "fork"}, {K: "seq", V: seq},
		{K: "cwd", V: cwd}, {K: "at", V: Now()}, {K: "cc_config", V: cfgDir}})
	if len(s.Regs) > regsMax {
		s.Regs = s.Regs[len(s.Regs)-regsMax:]
	}
	return s, b, prev, Write(filepath.Join(d, "sessions.json"), s.obj())
}

// StartMatches is amdx's _cca_start_matches: Claude Code's recorded start of a process against ours (cli.Proc's),
// tolerant where the two are written differently (Windows: FILETIME or .NET ticks; macOS: `ps -o lstart=` in
// another time zone or spacing, or epoch seconds or milliseconds).
func StartMatches(recorded, actual string) bool {
	if actual == "" || actual == "0" {
		return false
	}
	r, a := strings.TrimSpace(recorded), strings.TrimSpace(actual)
	if cli.Win() {
		if r == a {
			return true
		}
		x, err1 := strconv.ParseInt(r, 10, 64)
		y, err2 := strconv.ParseInt(a, 10, 64)
		return err1 == nil && err2 == nil && (x > 300000000000000000) != (y > 300000000000000000)
	}
	if r == a {
		return true
	}
	if !isDarwin() {
		return false
	}
	if strings.Join(strings.Fields(r), " ") == strings.Join(strings.Fields(a), " ") {
		return true
	}
	ta, ok := macSeconds(a)
	if !ok {
		return false
	}
	if isDigits(r) {
		n, _ := strconv.ParseFloat(r, 64)
		if n > 1e11 {
			n /= 1000
		}
		d := n - float64(ta)
		return d < 1 && d > -1
	}
	tr, ok := macSeconds(r)
	if !ok {
		return false
	}
	d := tr - ta
	if d < 0 {
		d = -d
	}
	return d <= 14*3600 && (tr-ta)%900 == 0
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

const (
	startedAtMaxSkewMs = 5000
	epochMsMin         = int64(1_000_000_000_000)
	epochMsMax         = int64(10_000_000_000_000)
	epochSecMin        = int64(1_000_000_000)
	epochSecMax        = int64(10_000_000_000)
	winFiletimeEpoch   = int64(116444736000000000)
)

func startedAtEpochMs(v any) (int64, bool) {
	if v == nil {
		return 0, false
	}
	if _, isBool := v.(bool); isBool {
		return 0, false
	}
	var ms int64
	switch x := v.(type) {
	case int64:
		ms = x
	case int:
		ms = int64(x)
	case uint64:
		if x > uint64(epochMsMax) {
			return 0, false
		}
		ms = int64(x)
	case string:
		s := strings.TrimSpace(x)
		if !isDigits(s) {
			return 0, false
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, false
		}
		ms = n
	default:
		if n, ok := v.(interface{ Int64() (int64, error) }); ok {
			if s := v.(interface{ String() string }).String(); strings.ContainsAny(s, ".eE") {
				return 0, false
			}
			i, err := n.Int64()
			if err != nil {
				return 0, false
			}
			ms = i
		} else {
			return 0, false
		}
	}
	if ms < epochMsMin || ms >= epochMsMax {
		return 0, false
	}
	return ms, true
}

func actualStartMs(actual string) (int64, bool) {
	a := strings.TrimSpace(actual)
	if a == "" || a == "0" {
		return 0, false
	}
	if ta, ok := macSeconds(a); ok && ta > 0 {
		return ta * 1000, true
	}
	if !isDigits(a) {
		return 0, false
	}
	n, err := strconv.ParseInt(a, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	if n >= winFiletimeEpoch {
		return (n - winFiletimeEpoch) / 10000, true
	}
	if n >= epochMsMin && n < epochMsMax {
		return n, true
	}
	if n >= epochSecMin && n < epochSecMax {
		return n * 1000, true
	}
	return 0, false
}

func startedAtMatches(v any, actual string) bool {
	ms, ok := startedAtEpochMs(v)
	if !ok {
		return false
	}
	actMs, ok := actualStartMs(actual)
	if !ok {
		return false
	}
	diff := ms - actMs
	if diff < 0 {
		diff = -diff
	}
	return diff <= startedAtMaxSkewMs
}

// CCRecordMatches is amdx's _cca_cc_record_matches: Claude Code's session record names the process that started at
// actual (its procStart, else an older procStartFt; if neither is present, falls back to startedAt epoch ms
// within a tight bounded skew of actual).
func CCRecordMatches(rec cli.Obj, actual string) bool {
	if rec == nil || actual == "" || actual == "0" {
		return false
	}
	hasExplicit := false
	for _, k := range []string{"procStart", "procStartFt"} {
		if v, ok := rec.Get(k); ok && v != nil {
			hasExplicit = true
			if StartMatches(pyStr(v), actual) {
				return true
			}
		}
	}
	if hasExplicit {
		return false
	}
	if v, ok := rec.Get("startedAt"); ok && v != nil {
		return startedAtMatches(v, actual)
	}
	return false
}

// pyStr is str(v) for a JSON scalar.
func pyStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return pyjson.Dumps(v)
}

// ccRecord is Claude Code's own record of the session host runs: <ccConfig or CLAUDE_CONFIG_DIR or ~/.claude>/sessions/<pid>.json.
func ccRecord(h *Host, ccConfig string) cli.Obj {
	cfgd := ccConfig
	if cfgd == "" {
		cfgd = os.Getenv("CLAUDE_CONFIG_DIR")
	}
	if cfgd == "" {
		cfgd = filepath.Join(cli.Home(), ".claude")
	}
	return Read(filepath.Join(cfgd, "sessions", strconv.Itoa(h.Pid)+".json"))
}

// CCKindWithConfig is amdx's _cca_cc_kind(host, cc_config=...).
func CCKindWithConfig(h *Host, ccConfig string) cli.Obj {
	if h == nil || h.Start == "" || h.Start == "0" {
		return nil
	}
	rec := ccRecord(h, ccConfig)
	if rec == nil || !CCRecordMatches(rec, h.Start) {
		return nil
	}
	ep, ok1 := mustStr(rec, "entrypoint")
	kind, ok2 := mustStr(rec, "kind")
	if !ok1 || !ok2 {
		return nil
	}
	return cli.Obj{{K: "cc_entrypoint", V: cut(ep, 64)}, {K: "cc_kind", V: cut(kind, 64)}}
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

func mustStr(o cli.Obj, k string) (string, bool) {
	v, ok := o.Get(k)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// Displaced is what a Bind replaced (amdx's `displaced`), taken under its lock, for BindUndo.
type Displaced struct {
	SessionID string
	Existed   bool
	Prev      cli.Obj // the session's previous binding, or nil
	Others    cli.Obj // the bindings of that cell it removed (session id → binding)
}

// Entry is the stored cell a binding names (a cells.json entry's fields).
// Harness is optional: empty (default) omits the field for byte parity with Python claude-attach;
// non-empty (e.g. "agy-attach") records which harness owns the binding so `cell attach --as` restart picks it.
type Entry struct {
	Name, InstanceID, MeshID, MeshName string // MeshID/MeshName "": None
	Harness                            string // "": omitted (claude-attach default)
	ProxyKind                          string // "": omitted (e.g. "mcp-attach" for claude-desktop)
}

func strOrNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ErrTargetVerifyFailed is returned by BindWithConfigAndVerify when the locked TOCTOU re-verification rejects the target.
var ErrTargetVerifyFailed = errors.New("target verification failed")

// ErrUnsafePath indicates an attach store directory, lock file, or bindings.json is a symlink or non-regular file.
var ErrUnsafePath = errors.New("ccattach: unsafe path")

// Bind is amdx's _cca_bind: bind sessionID to the stored cell e; latest bind wins (any other session bound to that
// cell loses it). host's Claude Code record's entrypoint and kind are kept. displaced, when not nil, gets what was
// replaced. It returns the binding written.
func Bind(sessionID string, e Entry, cwd string, h *Host, displaced *Displaced) (cli.Obj, error) {
	return BindWithConfigAndVerify(sessionID, e, cwd, h, displaced, "", nil)
}

// BindWithConfig is amdx's _cca_bind(..., cc_config=...).
func BindWithConfig(sessionID string, e Entry, cwd string, h *Host, displaced *Displaced, ccConfig string) (cli.Obj, error) {
	return BindWithConfigAndVerify(sessionID, e, cwd, h, displaced, ccConfig, nil)
}

// BindWithConfigAndVerify is amdx's _cca_bind(..., cc_config=..., verify_locked=...): runs verifyLocked under
// attach.lock immediately before writing bindings.json when non-nil.
func BindWithConfigAndVerify(sessionID string, e Entry, cwd string, h *Host, displaced *Displaced, ccConfig string,
	verifyLocked func(*Sessions, *Bindings) bool) (cli.Obj, error) {
	if !IDRE.MatchString(sessionID) {
		return nil, errors.New("bad session id")
	}
	if !IIDRE.MatchString(e.InstanceID) {
		return nil, errors.New("bad cell entry")
	}
	kind := CCKindWithConfig(h, ccConfig)
	d, err := Dir()
	if err != nil {
		return nil, err
	}
	l, err := Lock(d, -1)
	if err != nil {
		return nil, err
	}
	defer l.Unlock()
	s, b := ReadSessions(d), ReadBindings(d)
	if verifyLocked != nil && !verifyLocked(s, b) {
		return nil, ErrTargetVerifyFailed
	}
	path := filepath.Join(d, "bindings.json")
	if displaced != nil {
		_, statErr := os.Lstat(path)
		displaced.SessionID, displaced.Existed, displaced.Prev = sessionID, statErr == nil, b.Get(sessionID)
		displaced.Others = cli.Obj{}
		for _, kv := range b.Sessions {
			if kv.K != sessionID && cli.GetStr(kv.V, "instance_id") == e.InstanceID {
				displaced.Others = append(displaced.Others, kv)
			}
		}
	}
	// C2: Preserve any existing comes_back_after_restart value for this instance_id across re-binds;
	// default to true ONLY when no prior value exists.
	existingComesBack := true
	hasExistingComesBack := false
	if cur := b.Get(sessionID); cur != nil && cli.GetStr(cur, "instance_id") == e.InstanceID {
		if v, ok := cur.Get("comes_back_after_restart"); ok {
			if cb, ok := v.(bool); ok {
				existingComesBack = cb
				hasExistingComesBack = true
			}
		}
	}
	var drop []string
	bestDropSeq := -1
	for _, kv := range b.Sessions {
		if kv.K != sessionID && cli.GetStr(kv.V, "instance_id") == e.InstanceID {
			drop = append(drop, kv.K)
			if !hasExistingComesBack {
				if o, ok := kv.V.(cli.Obj); ok {
					if v, ok := o.Get("comes_back_after_restart"); ok {
						if cb, ok := v.(bool); ok {
							sq, _ := o.Get("seq")
							n, _ := intVal(sq)
							if n >= bestDropSeq {
								bestDropSeq = n
								existingComesBack = cb
								hasExistingComesBack = true
							}
						}
					}
				}
			}
		}
	}
	for _, sid := range drop {
		b.del(sid)
	}
	bd := cli.Obj{{K: "cell", V: e.Name}, {K: "mesh_id", V: strOrNil(e.MeshID)}, {K: "mesh_name", V: strOrNil(e.MeshName)},
		{K: "instance_id", V: e.InstanceID}, {K: "cwd", V: cwd}, {K: "seq", V: NextSeq(s, b)}, {K: "bound_at", V: Now()}}
	if e.Harness != "" {
		bd = append(bd, pyjson.KV{K: "harness", V: e.Harness}, pyjson.KV{K: "comes_back_after_restart", V: existingComesBack})
	}
	if e.ProxyKind != "" {
		bd = append(bd, pyjson.KV{K: "proxy_kind", V: e.ProxyKind})
	}
	bd = append(bd, kind...)
	b.Sessions = b.Sessions.Set(sessionID, bd)
	if err := Write(path, b.obj()); err != nil {
		return nil, err
	}
	ClearForgottenLocked(d, sessionID)
	return bd, nil
}

// BindUndo is amdx's _cca_bind_undo: undo the Bind that wrote `written`, under the same lock: the session's previous
// binding (or none) and the bindings of that cell it removed come back, never over a newer one; nothing when the
// session was bound again meanwhile. Never fails.
func BindUndo(snap *Displaced, written cli.Obj) {
	if snap == nil {
		return
	}
	d, err := Dir()
	if err != nil {
		return
	}
	l, err := Lock(d, -1)
	if err != nil {
		return
	}
	defer l.Unlock()
	path := filepath.Join(d, "bindings.json")
	b := ReadBindings(d)
	cur := b.Get(snap.SessionID)
	if cur == nil || pyjson.Canonical(cur) != pyjson.Canonical(written) {
		return
	}
	b.del(snap.SessionID)
	if snap.Prev != nil {
		piid := cli.GetStr(snap.Prev, "instance_id")
		taken := false
		for _, kv := range b.Sessions {
			if cli.GetStr(kv.V, "instance_id") == piid {
				taken = true
			}
		}
		if !taken {
			b.Sessions = b.Sessions.Set(snap.SessionID, snap.Prev)
		}
	}
	for _, kv := range snap.Others {
		if _, ok := b.Sessions.Get(kv.K); !ok {
			b.Sessions = append(b.Sessions, kv)
		}
	}
	if len(b.Sessions) == 0 && !snap.Existed {
		_ = os.Remove(path)
		return
	}
	_ = Write(path, b.obj())
}

// CheckBindingsPathSafe verifies that the attach directory (if present), attach.lock, and bindings.json
// are safe private paths (not symlinks or non-regular files) without creating or mutating any files.
// On error, it returns the offending path and an error wrapping ErrUnsafePath when unsafe.
func CheckBindingsPathSafe() (string, error) {
	root := Root()
	fi, err := os.Lstat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return root, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return root, ErrUnsafePath
	}
	for _, name := range []string{"attach.lock", "bindings.json"} {
		p := filepath.Join(root, name)
		pfi, perr := os.Lstat(p)
		if perr != nil {
			if errors.Is(perr, os.ErrNotExist) {
				continue
			}
			return p, perr
		}
		if pfi.Mode()&os.ModeSymlink != 0 || !pfi.Mode().IsRegular() {
			return p, ErrUnsafePath
		}
	}
	return "", nil
}

// UnbindByInstanceIDLocked removes all bindings in bindings.json matching iid while the caller holds attach.lock.
// Returns the number of removed bindings. Refuses symlinks and non-regular files with ErrUnsafePath.
func UnbindByInstanceIDLocked(d, iid string) (int, error) {
	if !IIDRE.MatchString(iid) {
		return 0, errors.New("bad instance id")
	}
	path := filepath.Join(d, "bindings.json")
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return 0, ErrUnsafePath
	}
	b := ReadBindings(d)
	var drop []string
	for _, kv := range b.Sessions {
		entryIID := cli.GetStr(kv.V, "instance_id")
		if entryIID == iid || (entryIID == "" && matchesSyntheticHarnessSessionKey(kv.K, iid)) {
			drop = append(drop, kv.K)
		}
	}
	if len(drop) == 0 {
		return 0, nil
	}
	for _, sid := range drop {
		b.del(sid)
	}
	if err := Write(path, b.obj()); err != nil {
		return 0, err
	}
	return len(drop), nil
}

// UnbindByInstanceID removes all bindings in bindings.json matching iid under attach.lock.
// Returns the number of removed bindings. When the attach directory or bindings.json does not exist,
// returns (0, nil) without creating files. Refuses symlinks and non-regular files with ErrUnsafePath.
func UnbindByInstanceID(iid string) (int, error) {
	if !IIDRE.MatchString(iid) {
		return 0, errors.New("bad instance id")
	}
	if _, err := CheckBindingsPathSafe(); err != nil {
		return 0, err
	}
	root := Root()
	if _, err := os.Lstat(root); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	d, err := Dir()
	if err != nil {
		return 0, err
	}
	path := filepath.Join(d, "bindings.json")
	if _, err := os.Lstat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	l, err := Lock(d, -1)
	if err != nil {
		return 0, err
	}
	defer l.Unlock()
	return UnbindByInstanceIDLocked(d, iid)
}

// Binding is amdx's _cca_binding: the binding of the session host runs (§2.2), with its "session_id", or nil.
func Binding(h *Host) cli.Obj {
	d, err := Dir()
	if err != nil {
		return nil
	}
	sid, bd := Resolve(ReadSessions(d), ReadBindings(d), h)
	if bd == nil {
		return nil
	}
	out := append(cli.Obj{}, bd...)
	return out.Set("session_id", sid)
}

// ProxyState is amdx's _cca_proxy_state: A/cells/<iid>.json when the proxy it names runs, else nil.
func ProxyState(iid string) cli.Obj {
	if !IIDRE.MatchString(iid) {
		return nil
	}
	d, err := Dir()
	if err != nil {
		return nil
	}
	return ProxyStateInDir(d, iid)
}

// ProxyStateInDir reads <d>/cells/<iid>.json when the proxy it names is live, else nil.
func ProxyStateInDir(d, iid string) cli.Obj {
	if !IIDRE.MatchString(iid) || strings.TrimSpace(d) == "" {
		return nil
	}
	st := Read(filepath.Join(d, "cells", iid+".json"))
	if st == nil || cli.GetStr(st, "instance_id") != iid {
		return nil
	}
	pv, _ := st.Get("port")
	port, ok := intVal(pv)
	tok := cli.GetStr(st, "token")
	pidv, _ := st.Get("pid")
	pid, ok2 := intVal(pidv)
	sv, _ := st.Get("proc_start")
	start, ok3 := sv.(string)
	if !ok || port <= 0 || port >= 65536 || !tokenRE.MatchString(tok) || !ok2 || !ok3 || !Live(pid, start) {
		return nil
	}
	return st
}

// ProxyDirOf is amdx's _cell_attach_proxy_dir: A/p/<16 hex of sha256(instance id)>.
func ProxyDirOf(d, iid string) string {
	return filepath.Join(d, ProxyDir, sha256hex(iid)[:16])
}

// Stopped is amdx's _cell_attach_stopped: `mesh cell stop` stopped this attached cell's proxy.
func Stopped(iid string) bool {
	d, err := Dir()
	if err != nil {
		return false
	}
	return StoppedInDir(d, iid)
}

// StoppedInDir checks whether the stopped mark exists for iid under attach dir d.
func StoppedInDir(d, iid string) bool {
	if strings.TrimSpace(d) == "" {
		return false
	}
	_, err := os.Lstat(filepath.Join(ProxyDirOf(d, iid), stopFile))
	return err == nil
}

// StopMark is amdx's _cell_attach_stop_mark: write (on) or remove the stopped mark. Never fails.
func StopMark(iid string, on bool) {
	d, err := Dir()
	if err != nil {
		return
	}
	StopMarkInDir(d, iid, on)
}

// StopMarkInDir writes (on) or removes the stopped mark for iid under attach dir d. Never fails.
func StopMarkInDir(d, iid string, on bool) {
	if strings.TrimSpace(d) == "" {
		return
	}
	pd := ProxyDirOf(d, iid)
	p := filepath.Join(pd, stopFile)
	if on {
		if cli.EnsurePrivateDir(pd, cli.StateHome()) == nil {
			_ = cli.WritePrivate(p, []byte("{}\n"))
		}
		return
	}
	if _, err := os.Lstat(p); err == nil {
		_ = os.Remove(p)
	}
}

// UnbindCellInDir removes all bindings and attach cell state files for iid under attach dir d.
func UnbindCellInDir(d, iid string) error {
	if !IIDRE.MatchString(iid) || strings.TrimSpace(d) == "" {
		return nil
	}
	if _, err := os.Lstat(d); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	l, err := Lock(d, -1)
	if err != nil {
		return err
	}
	defer l.Unlock()
	path := filepath.Join(d, "bindings.json")
	b := ReadBindings(d)
	var drop []string
	for _, kv := range b.Sessions {
		entryIID := cli.GetStr(kv.V, "instance_id")
		if entryIID == iid || (entryIID == "" && matchesSyntheticHarnessSessionKey(kv.K, iid)) {
			drop = append(drop, kv.K)
		}
	}
	if len(drop) > 0 {
		for _, sid := range drop {
			b.del(sid)
		}
		if err := Write(path, b.obj()); err != nil {
			return err
		}
	}
	for _, name := range []string{iid + ".json", iid + ".messages.json"} {
		p := filepath.Join(d, "cells", name)
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&os.ModeSymlink == 0 {
			_ = os.Remove(p)
		}
	}
	return nil
}
