package proxy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// RegEntry is one island registry entry (`<proxy_id>.json`), or nil for a --config link.
type RegEntry struct {
	ProxyID   string
	Aid       string
	Name      string
	Pid       int
	ProcStart string
	Sock      string
}

type regCache struct {
	key pf.StatKey
	e   *RegEntry
}

// Registry is the island's live registry dir: one entry and one link socket per proxy. Entries are read, never
// removed, by other proxies; each proxy removes only its own files.
type Registry struct {
	p         *Proxy
	Path      string
	Base      string
	EntryPath string
	SockPath  string
	entryIno  uint64
	sockIno   uint64
	nameLock  *os.File
	mu        sync.Mutex
	cache     map[string]regCache
	againAt   float64 // mono: no try to make our folder again before it (CheckSelf)
	rulesPath string
	rulesSaid string
	rulesOver atomic.Bool // withdrawn: no note is written any more
	published atomic.Bool // our entry was written once
}

// NewRegistry is Registry(proxy, path, base).
func NewRegistry(p *Proxy, path, base string) *Registry {
	abs, _ := filepath.Abs(path)
	return &Registry{p: p, Path: abs, Base: base, EntryPath: filepath.Join(abs, p.ID+".json"),
		rulesPath: filepath.Join(abs, p.ID+".rules"),
		SockPath:  filepath.Join(abs, p.ID+".sock"), cache: map[string]regCache{}}
}

// EnsureDir is ensure_dir: secure_dirs(path, base).
func (r *Registry) EnsureDir() { SecureDirs(r.Path, r.Base) }

// LockName holds an exclusive lock on the agent name for the proxy's lifetime.
func (r *Registry) LockName() {
	if why := r.lockName(); why != "" {
		die(ExitConfig, why)
	}
}

// lockName is LockName with the reason when it can't. Held already, by the file that is in the folder: nothing to do.
func (r *Registry) lockName() string {
	p := filepath.Join(r.Path, "name-"+r.p.Agent+".lock")
	if r.nameLock != nil {
		held, err1 := r.nameLock.Stat()
		there, err2 := os.Stat(p)
		if err1 == nil && err2 == nil && os.SameFile(held, there) {
			return ""
		}
	}
	f, err := pf.OpenNoFollow(p, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Sprintf(CannotOpenText, p, pf.StrError(err))
	}
	if err := pf.LockNB(f.Fd()); err != nil {
		f.Close()
		if errors.Is(err, pf.ErrLocked) {
			return fmt.Sprintf(LiveAgentText, r.p.Agent, r.p.Island)
		}
		return fmt.Sprintf(CannotOpenText, p, pf.StrError(err))
	}
	if r.nameLock != nil {
		r.nameLock.Close()
	}
	r.nameLock = f
	return ""
}

// CheckSelf is the watchdog: if our own entry vanished or was replaced, publish it again. With the whole folder (systemd
// removes /run/user/<uid> with the last login session) our link socket and name lock are gone too: first they, then the
// entry that names them. While that can't be, it is tried every RegAgainS. False: the folder says nothing about the others
// now (it is gone, or was just made again and they make their entries within that time, too).
func (r *Registry) CheckSelf() bool {
	now := mono()
	fi, err := os.Stat(r.EntryPath)
	ok := err == nil && pf.InoAt(r.EntryPath, fi) == r.entryIno
	if ok || r.entryIno == 0 || r.p.stopping.Load() || now < r.againAt {
		return now >= r.againAt
	}
	r.p.Event("registry_republish")
	if _, err := os.Lstat(r.SockPath); errors.Is(err, os.ErrNotExist) {
		r.againAt = now + RegAgainS
		if err := r.p.listenAgain(); err != nil {
			r.p.Event("registry_error", "error", pf.PyErrName(err))
			return false
		}
		r.againAt = now + RegAgainS + 2*RegScanS
	}
	r.Publish(r.sockIno)
	return now >= r.againAt
}

// PreviousSockIno is the sock_ino our previous run recorded in its entry (0 when none).
func (r *Registry) PreviousSockIno() uint64 {
	b, err := os.ReadFile(r.EntryPath)
	if err != nil {
		return 0
	}
	m, ok := pyjson.LoadsObject(b)
	if !ok {
		return 0
	}
	n, ok := pyjson.Int(m["sock_ino"])
	if !ok {
		return 0
	}
	return uint64(n)
}

// Publish writes our entry.
func (r *Registry) Publish(sockIno uint64) {
	r.sockIno = sockIno
	me := os.Getpid()
	start, _ := pf.ProcStart(me)
	ino, err := fsx.AtomicJSON(r.EntryPath, pyjson.Dumps(pyjson.Obj{{"v", 1}, {"proxy_id", r.p.ID}, {"aid", r.p.Aid},
		{"name", r.p.Agent}, {"island", r.p.Island}, {"pid", me}, {"proc_start", start}, {"sock", r.SockPath},
		{"sock_ino", sockIno}, {"started", nowMs()}}))
	if err != nil {
		panic(err)
	}
	r.entryIno = ino
	r.published.Store(true)
}

// Read is the live entry of proxyID, or nil (unknown, malformed, other island, or its process is gone). unread: the
// entry is there but can't be read just now, which says nothing about the peer. That is never remembered: the next
// call reads again.
func (r *Registry) Read(proxyID string) (e *RegEntry, unread bool) {
	if !ProxyIDRe.MatchString(proxyID) || proxyID == r.p.ID {
		return nil, false
	}
	path := filepath.Join(r.Path, proxyID+".json")
	now := time.Now()
	fi, err := os.Stat(path)
	if err != nil {
		r.mu.Lock()
		delete(r.cache, proxyID)
		r.mu.Unlock()
		return nil, !notThere(err)
	}
	key := pf.KeyOf(fi)
	r.mu.Lock()
	hit, ok := r.cache[proxyID]
	if ok && hit.key != key {
		delete(r.cache, proxyID) // whatever the read below says, the older value never comes back
	}
	r.mu.Unlock()
	if ok && hit.key == key {
		e = hit.e
	} else {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, !notThere(err)
		}
		e = r.parse(b, proxyID)
		if pf.StatSettled(fi, now) {
			r.mu.Lock()
			r.cache[proxyID] = regCache{key, e}
			r.mu.Unlock()
		}
	}
	if e == nil || !e.running() {
		return nil, false
	}
	return e, false
}

// running reports whether the very process an entry names still runs.
func (e *RegEntry) running() bool {
	st, err := pf.ProcStart(e.Pid)
	return err == nil && st == e.ProcStart
}

// parse is the entry in b, or nil when it is malformed or another island's.
func (r *Registry) parse(b []byte, proxyID string) *RegEntry {
	m, ok := pyjson.LoadsObject(b)
	if !ok {
		return nil
	}
	pid, okPid := pyjson.IntOrBool(m["pid"])
	strs := map[string]string{}
	for _, k := range []string{"aid", "name", "sock", "proc_start"} {
		s, ok := m[k].(string)
		if !ok {
			return nil
		}
		strs[k] = s
	}
	island, _ := m["island"].(string)
	_, islandIsStr := m["island"].(string)
	if !pyjson.EqInt(m["v"], 1) || m["proxy_id"] != proxyID || !islandIsStr || island != r.p.Island || !okPid ||
		!AidRe.MatchString(strs["aid"]) || len(strs["aid"]) < 11 || ProxyIDOf(strs["aid"]) != proxyID ||
		!NameRe.MatchString(strs["name"]) || strs["sock"] != filepath.Join(r.Path, proxyID+".sock") {
		return nil
	}
	return &RegEntry{ProxyID: proxyID, Aid: strs["aid"], Name: strs["name"], Pid: int(pid),
		ProcStart: strs["proc_start"], Sock: strs["sock"]}
}

// DirKey is (ino, mtime_ns) of the registry dir, or nil.
func (r *Registry) DirKey() *[2]int64 {
	fi, err := os.Stat(r.Path)
	if err != nil {
		return nil
	}
	k := [2]int64{int64(pf.InoAt(r.Path, fi)), fi.ModTime().UnixNano()}
	return &k
}

// Scan is every live entry by proxy id. One that can't be read just now is left out: before a caller takes a missing
// one for a peer that is gone, it asks Read.
func (r *Registry) Scan() map[string]*RegEntry {
	out := map[string]*RegEntry{}
	ents, err := os.ReadDir(r.Path)
	if err != nil {
		return out
	}
	present := map[string]bool{}
	for _, de := range ents {
		n := de.Name()
		if strings.HasSuffix(n, ".json") {
			id := strings.TrimSuffix(n, ".json")
			present[id] = true
			if e, _ := r.Read(id); e != nil {
				out[e.ProxyID] = e
			}
		}
	}
	r.mu.Lock()
	for k := range r.cache {
		if !present[k] {
			delete(r.cache, k)
		}
	}
	r.mu.Unlock()
	return out
}

// Withdraw removes our entry (only the file we wrote).
func (r *Registry) Withdraw() {
	fsx.UnlinkIfIno(r.EntryPath, r.entryIno)
	r.rulesOver.Store(true)
	if r.rulesSaid != "" {
		_ = os.Remove(r.rulesPath)
	}
}

// SayRules is say_rules: `<proxy_id>.rules` next to our entry says which version of the rules file is in force here. `a4sx mesh
// deny` and `mesh allow` wait for it before they say that a change counts.
func (r *Registry) SayRules(state pyjson.Obj) {
	if _, err := os.Stat(r.EntryPath); err != nil && r.published.Load() {
		return // our entry is gone: a folder that is gone, or is another one now, is made or refused first (CheckSelf)
	}
	start, _ := pf.ProcStart(os.Getpid())
	doc := pyjson.Dumps(append(pyjson.Obj{{K: "v", V: 1}, {K: "name", V: r.p.Agent}, {K: "pid", V: os.Getpid()},
		{K: "proc_start", V: start}}, state...))
	if _, err := os.Lstat(r.rulesPath); r.rulesOver.Load() || (doc == r.rulesSaid && err == nil) { // (/tmp is cleaned by age)
		return
	}
	if _, err := fsx.AtomicJSON(r.rulesPath, doc); err != nil {
		if doc != r.rulesSaid { // (else it was deleted: tried again without a word)
			r.p.Event("rules_note_failed", "error", pf.PyErrName(err))
		}
		return
	}
	r.rulesSaid = doc
}

// SecureDirs creates (0700) or reuses every directory from below base down to path. Each must be a real directory
// owned by this uid with mode 0700, or another local user could join or watch the island.
func SecureDirs(path, base string) string {
	path, why := secureDirs(path, base)
	if why != "" {
		die(ExitConfig, why)
	}
	return path
}

// secureDirs is SecureDirs with the reason when it can't.
func secureDirs(path, base string) (dir, why string) {
	path, _ = filepath.Abs(path)
	base, _ = filepath.Abs(base)
	if !within(path, base) || within(base, path) {
		return path, fmt.Sprintf(RegistryBelowText, path, base)
	}
	rel, _ := filepath.Rel(base, path)
	cur := base
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		if err := pf.MkdirPrivate(cur); err != nil && !errors.Is(err, os.ErrExist) {
			return path, fmt.Sprintf(CannotCreateText, cur, pf.StrError(err))
		}
		fi, err := os.Lstat(cur)
		if err != nil {
			return path, fmt.Sprintf(CannotCreateText, cur, pf.StrError(err))
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || pf.IsReparsePoint(cur) {
			return path, fmt.Sprintf(NotRealDirText, cur)
		}
		if why := pf.CheckSecureDir(fi, cur); why != "" {
			return path, why
		}
	}
	return path, ""
}

// within is _within: os.path.commonpath([path, root]) == root.
func within(path, root string) bool {
	if in, ok := withinOS(path, root); ok { // Windows: ntpath.commonpath
		return in
	}
	if path == root {
		return true
	}
	if root == "/" {
		return strings.HasPrefix(path, "/")
	}
	return strings.HasPrefix(path, root+"/")
}
