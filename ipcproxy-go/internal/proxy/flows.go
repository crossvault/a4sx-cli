package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// Who is (aid, name) of an agent; an empty Aid is None, NoName means the name is None.
type Who struct {
	Aid    string
	Name   string
	NoName bool
}

// Flow is one normalised flows.json entry (or a static --config flow).
type Flow struct {
	Raw       map[string]any // every key of the entry, direction and replies normalised (no "_" keys)
	Key       string         // _fkey: the entry as sorted JSON
	Direction string
	Replies   string
	Exp       *float64 // the `expires` date (unix s), or nil
	Mono      float64  // its monotonic deadline (pinned when first loaded)
}

func (f *Flow) aidSide(side string) (string, bool) {
	v, ok := f.Raw[side+"_aid"]
	if !ok || v == nil {
		return "", false
	}
	s, _ := v.(string)
	return s, true
}

// side is _side: does the flow's side ("from"/"to") match who?
func (f *Flow) side(side string, who Who) bool {
	if v, ok := f.Raw[side+"_aid"]; ok && v != nil {
		if who.Aid == "" {
			return false
		}
		s, isStr := v.(string)
		return isStr && (s == "*" || s == who.Aid)
	}
	v, ok := f.Raw[side]
	if !ok || v == nil || who.NoName {
		return false
	}
	s, isStr := v.(string)
	return isStr && s == who.Name
}

func (f *Flow) live(now, m float64) bool {
	return f.Exp == nil || (*f.Exp > now && f.Mono > m)
}

// Deny is one local deny entry (v0.4 §23.2).
type Deny struct{ From, To, FromName, ToName string }

func fkey(raw map[string]any) string { return pyjson.DumpsSorted(raw) }

var errFlows = errors.New("invalid flows")

func parseExpiry(v any) (*float64, error) {
	if v == nil {
		return nil, nil
	}
	s, ok := v.(string)
	if !ok || !IsoRe.MatchString(s) {
		return nil, errFlows
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil || t.Year() == 0 { // Python has no year 0
		return nil, errFlows
	}
	f := float64(t.Unix())
	return &f, nil
}

// fullAid: an address and nothing after it (AidRe takes a line end, as Python's match does).
func fullAid(s string) bool { return AidRe.MatchString(s) && !strings.HasSuffix(s, "\n") }

func checkAidPair(a, b any) (string, string, error) {
	as, ok1 := a.(string)
	bs, ok2 := b.(string)
	if !ok1 || !ok2 || as == "" || bs == "" {
		return "", "", errFlows
	}
	if as == "*" && bs == "*" {
		return "", "", errFlows
	}
	for _, x := range []string{as, bs} {
		if x != "*" && !fullAid(x) {
			return "", "", errFlows
		}
	}
	return as, bs, nil
}

func checkStrKeys(m map[string]any) error {
	for _, k := range []string{"id", "from_name", "to_name", "note"} {
		if v, ok := m[k]; ok {
			if _, isStr := v.(string); !isStr {
				return errFlows
			}
		}
	}
	return nil
}

// ValidateFlowsDoc is validate_flows_doc.
func ValidateFlowsDoc(doc any) ([]*Flow, error) {
	d, ok := doc.(map[string]any)
	if _, isBool := d["version"].(bool); !ok || isBool || !pyjson.EqInt(d["version"], 1) {
		return nil, errFlows
	}
	list, ok := d["flows"].([]any)
	if !ok {
		return nil, errFlows
	}
	var out []*Flow
	for _, e := range list {
		f, ok := e.(map[string]any)
		if !ok {
			return nil, errFlows
		}
		if _, _, err := checkAidPair(f["from_aid"], f["to_aid"]); err != nil {
			return nil, err
		}
		dir, rep := "one-way", "none"
		if v, ok := f["direction"]; ok {
			s, _ := v.(string)
			if _, isStr := v.(string); !isStr {
				return nil, errFlows
			}
			dir = s
		}
		if v, ok := f["replies"]; ok {
			s, isStr := v.(string)
			if !isStr {
				return nil, errFlows
			}
			rep = s
		}
		if (dir != "one-way" && dir != "both") || (rep != "none" && rep != "allowed") {
			return nil, errFlows
		}
		if err := checkStrKeys(f); err != nil {
			return nil, err
		}
		exp, err := parseExpiry(f["expires"])
		if err != nil {
			return nil, err
		}
		out = append(out, newFlow(f, dir, rep, exp))
	}
	return out, nil
}

func newFlow(src map[string]any, dir, rep string, exp *float64) *Flow {
	raw := make(map[string]any, len(src)+2)
	for k, v := range src {
		if len(k) > 0 && k[0] == '_' {
			continue
		}
		raw[k] = v
	}
	raw["direction"], raw["replies"] = dir, rep
	return &Flow{Raw: raw, Key: fkey(raw), Direction: dir, Replies: rep, Exp: exp}
}

// ValidateDeniesDoc is validate_denies_doc.
func ValidateDeniesDoc(doc any) ([]Deny, error) {
	d, ok := doc.(map[string]any)
	if !ok {
		return nil, errFlows
	}
	var ds any = []any{}
	if v, present := d["denies"]; present {
		ds = v
	}
	list, ok := ds.([]any)
	if !ok {
		return nil, errFlows
	}
	var out []Deny
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, errFlows
		}
		a, b, err := checkAidPair(m["from_aid"], m["to_aid"])
		if err != nil {
			return nil, err
		}
		if err := checkStrKeys(m); err != nil {
			return nil, err
		}
		fn, _ := m["from_name"].(string)
		tn, _ := m["to_name"].(string)
		out = append(out, Deny{a, b, fn, tn})
	}
	return out, nil
}

// FlowSource is the flows and blocks of the island flows.json (re-read when its stat changes, and in full every FlowFullS) or a
// static list (--config). No file: no flows and no blocks. The file also holds the person's blocks, so a file that is there but
// can't be used refuses EVERY pair (why != ""): at once when its content is invalid or too large, or when it can't be read and
// no good list is known. A read error while a good list is in force changes nothing for FlowReadFailS. A file that vanished
// counts as gone only after FlowGoneS (an editor may delete it and write it anew); until then what applied before stays.
type FlowSource struct {
	p         *Proxy
	path      string
	clock     func() float64
	mu        sync.Mutex
	sig       string
	State     string
	statKey   *flowsKey
	settled   bool // statKey may stand for the content (pf.StatSettled; a missing file counts as settled)
	hashedAt  float64
	deadlines map[string]float64
	entries   []*Flow
	denies    []Deny
	why       string   // refuse every pair, and why
	failAt    *float64 // since when it can't be read while a list is in force
	goneAt    *float64 // since when it is missing while a list is in force
	goneNote  bool     // it had blocks (or refused everything) and disappeared
	moved     []movedCell
	changes   int
	book      *cellAddresses
	other     *FlowSource // the second rules file (OtherFlows), a source of its own: only its blocks are asked
	holds     atomic.Bool // it has blocks, or refuses everything
	first     *FlowSource // for the second file: the source of the first one
}

type flowsKey struct {
	pf.StatKey
	mode    os.FileMode
	folders [2]folderKey // of the second file: rulesFileFolders
}

type folderKey struct {
	ino     uint64
	mode    os.FileMode
	gid, of int // its group, and the file's
}

type movedCell struct{ aid, text string } // a blocked cell with a new address

// NewFlowSource builds the flow source: `path` (local mode) or `static` (--config flows).
func NewFlowSource(p *Proxy, path string, static []any) *FlowSource {
	return newFlowSource(p, path, static, mono)
}

func newFlowSource(p *Proxy, path string, static []any, clock func() float64) *FlowSource {
	fs := &FlowSource{p: p, path: path, clock: clock, hashedAt: -1e18, deadlines: map[string]float64{},
		book: newCellAddresses(p, clock)}
	if path != "" {
		fs.State = "unloaded"
		fs.Poll(true)
		return fs
	}
	fs.State = "static"
	for _, e := range static {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		dir, rep := "one-way", "none"
		if s, ok := m["direction"].(string); ok {
			dir = s
		}
		if s, ok := m["replies"].(string); ok {
			rep = s
		}
		fs.entries = append(fs.entries, newFlow(m, dir, rep, nil))
	}
	return fs
}

// AlsoBlocks adds the second rules file: its blocks hold too. Called before the proxy runs.
func (fs *FlowSource) AlsoBlocks(path string) {
	o := &FlowSource{p: fs.p, path: path, clock: fs.clock, hashedAt: -1e18, deadlines: map[string]float64{}, book: fs.book,
		State: "unloaded", first: fs}
	fs.other = o
	o.poll(true)
}

// shut is the source whose file can't be used, so that every pair is refused, or else fs itself.
func (fs *FlowSource) shut() *FlowSource {
	if fs.other != nil && fs.NotSent() == "" && fs.other.NotSent() != "" {
		return fs.other
	}
	return fs
}

// ReadState is read_state: what this proxy has in force from the file a4sx writes, and the state of the second one
// (Registry.SayRules).
func (fs *FlowSource) ReadState() pyjson.Obj {
	var sha, other, otherState any
	if fs.other != nil {
		otherState = fs.other.StateNow()
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.sig != "" {
		sha = fs.sig
	}
	if fs.other != nil {
		other = fs.other.path
	}
	return pyjson.Obj{{K: "path", V: pyAbspath(fs.path)}, {K: "sha", V: sha}, {K: "state", V: fs.State}, {K: "other", V: other},
		{K: "other_state", V: otherState}}
}

// goneText is _gone_text, for a file that is gone; the other file's blocks may still hold.
func (fs *FlowSource) goneText() string {
	sib := fs.first
	if sib == nil {
		sib = fs.other
	}
	if sib != nil {
		if sib.holds.Load() { // not its mutex: it may be asking this one at the same moment
			return fmt.Sprintf(BlocksGoneOneText, printable(fs.path), printable(sib.path))
		}
	}
	return fmt.Sprintf(BlocksGoneText, printable(fs.path))
}

func sameFlows(a, b []*Flow) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Key != b[i].Key || (a[i].Exp == nil) != (b[i].Exp == nil) || (a[i].Exp != nil && *a[i].Exp != *b[i].Exp) {
			return false
		}
	}
	return true
}

func sameDenies(a, b []Deny) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Rev changes whenever an answer of Denied or the flows may have changed, whoever polled.
func (fs *FlowSource) Rev() [2]int {
	fs.mu.Lock()
	n := fs.changes
	fs.mu.Unlock()
	if fs.other != nil {
		fs.other.mu.Lock()
		n += fs.other.changes
		fs.other.mu.Unlock()
	}
	return [2]int{n, fs.book.Rev()}
}

func (fs *FlowSource) waitingUntil() (float64, bool) {
	switch {
	case fs.failAt != nil && fs.goneAt != nil:
		return min(*fs.failAt+FlowReadFailS, *fs.goneAt+FlowGoneS), true
	case fs.failAt != nil:
		return *fs.failAt + FlowReadFailS, true
	case fs.goneAt != nil:
		return *fs.goneAt + FlowGoneS, true
	}
	return 0, false
}

// Poll is poll of the file and of the second one, if there is one.
func (fs *FlowSource) Poll(force bool) bool {
	changed := fs.other != nil && fs.other.poll(force)
	return fs.poll(force) || changed
}

// poll re-reads the file when it changed (after a failed read, or while it is missing: once per FlowRetryS); true when what
// applies changed.
func (fs *FlowSource) poll(force bool) bool {
	if fs.path == "" {
		return false
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	var key *flowsKey
	settled, wall := true, time.Now()
	fi, serr := os.Stat(fs.path)
	if serr == nil {
		key, settled = &flowsKey{StatKey: pf.KeyOf(fi), mode: fi.Mode()}, pf.StatSettled(fi, wall)
		if fs.first != nil {
			for i, d := range rulesFileFolders(fs.path) {
				if st, err := os.Stat(d); err == nil {
					key.folders[i] = folderKey{pf.Ino(st), st.Mode(), pf.FileGid(st), pf.FileGid(fi)}
				}
			}
		}
	}
	now := fs.clock()
	due, waiting := fs.waitingUntil()
	every := FlowFullS
	if waiting || fs.State == "unreadable" {
		every = FlowRetryS
	}
	sameKey := (key == nil && fs.statKey == nil) || (key != nil && fs.statKey != nil && *key == *fs.statKey)
	if !force && sameKey && fs.settled && now-fs.hashedAt < every && fs.State != "unloaded" && !(waiting && now >= due) {
		return false
	}
	fs.statKey, fs.settled, fs.hashedAt = key, settled, now
	if fs.first != nil && key != nil && !rulesFileTheirs(fs.path) {
		return fs.shutNow(BlocksWhyNotOurs)
	}
	raw, err := readFlowsFile(fs.path)
	if errors.Is(err, os.ErrNotExist) {
		if key != nil && (fs.State == "unloaded" || fs.State == "missing") { // it was there a moment ago: what it said isn't known
			return fs.shutNow(BlocksWhyUnreadable)
		}
		if pf.LeadsNowhere(fs.path) {
			return fs.unreadable(now)
		}
		return fs.missing(now)
	}
	if errors.Is(err, errKeepsChanging) {
		return fs.shutNow(BlocksWhyUnreadable)
	}
	if err != nil {
		return fs.unreadable(now)
	}
	waited := waiting || fs.State == "unreadable"
	fs.failAt, fs.goneAt = nil, nil
	h := sha256.Sum256(raw)
	sig := hex.EncodeToString(h[:])
	if sig == fs.sig && fs.State != "unloaded" && !waited {
		return false
	}
	fs.sig = sig
	nw, denies, state, why := parseRules(raw)
	if why == "" {
		fs.pinDeadlines(nw, now) // an unusable or missing file must not forget known deadlines
	}
	return fs.apply(nw, denies, state, why)
}

// parseRules: what a rules file says, or why it can't be used.
func parseRules(raw []byte) (flows []*Flow, denies []Deny, state, why string) {
	if len(raw) > MaxFlowsBytes {
		return nil, nil, "too_big", fmt.Sprintf(BlocksWhyTooBig, MaxFlowsBytes>>20)
	}
	doc, why := blocksJSON(raw)
	if why != "" {
		return nil, nil, "invalid", why
	}
	flows, err := ValidateFlowsDoc(doc)
	if err == nil {
		denies, err = ValidateDeniesDoc(doc)
	}
	if err != nil {
		return nil, nil, "invalid", BlocksWhyInvalid
	}
	return flows, denies, "ok", ""
}

// OtherFlowsWhy is why a second rules file can't be used, or "": as a proxy that starts now takes it.
func OtherFlowsWhy(path string) string {
	if _, err := os.Stat(path); err != nil {
		return BlocksWhyUnreadable
	}
	if !rulesFileTheirs(path) {
		return BlocksWhyNotOurs
	}
	raw, err := readFlowsFile(path)
	if err != nil {
		return BlocksWhyUnreadable
	}
	_, _, _, why := parseRules(raw)
	return why
}

var errKeepsChanging = errors.New("changing")

// readFlowsFile reads a regular file only (a FIFO there must not make the proxy wait): the same file with the same content
// before and after. A link is followed.
func readFlowsFile(path string) ([]byte, error) {
	for range 3 {
		if _, err := os.Stat(path); err != nil { // (EvalSymlinks follows more links than the system)
			return nil, err
		}
		real, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, err
		}
		raw, same, err := readOnce(real)
		if err != nil || same {
			return raw, err
		}
	}
	return nil, errKeepsChanging
}

func readOnce(path string) (raw []byte, same bool, err error) {
	f, err := openFlows(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	was, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if raw, err = readAllFlows(f); err != nil {
		return nil, false, err
	}
	is, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	there, err := os.Stat(path)
	if err != nil {
		return nil, false, err
	}
	same = os.SameFile(is, there)
	for _, x := range []os.FileInfo{is, there} {
		same = same && x.Size() == was.Size() && x.ModTime().Equal(was.ModTime())
	}
	return raw, same, nil
}

// a test changes the file here
var readAllFlows = func(f *os.File) ([]byte, error) { return io.ReadAll(io.LimitReader(f, int64(MaxFlowsBytes)+1)) }

// rulesFileFolders is rules_file_folders: the folder a second rules file is named in, and the one it is in when that name is a
// link.
func rulesFileFolders(path string) [2]string {
	return [2]string{filepath.Dir(pyAbspath(path)), filepath.Dir(Realpath(path))}
}

// accountFiles is account_files: /etc/passwd and /etc/group. os/user can't list accounts. A test puts its own here.
var accountFiles = func() (passwd, group string, err error) {
	p, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return "", "", err
	}
	g, err := os.ReadFile("/etc/group")
	return string(p), string(g), err
}

// privateGroup is private_group: is gid this person's own private group, that is their primary group, with their name, and
// nobody else in it, neither as a listed member nor as another account's primary group? Another name with the same user id is
// the same person. What can't be looked up is no private group.
func privateGroup(gid, uid int) bool {
	passwd, group, err := accountFiles()
	if err != nil {
		return false
	}
	users, ok1 := accountRows(passwd)
	groups, ok2 := accountRows(group)
	if !ok1 || !ok2 {
		return false
	}
	me, id, name, names := strconv.Itoa(uid), strconv.Itoa(gid), "", map[string]bool{}
	for _, u := range users {
		switch {
		case u[2] == me && len(names) == 0:
			if u[3] != id {
				return false
			}
			name = u[0]
			names[name] = true
		case u[2] == me:
			names[u[0]] = true
		case u[3] == id:
			return false
		}
	}
	found := false
	for _, g := range groups {
		if g[2] != id {
			continue
		}
		if g[0] != name {
			return false
		}
		found = true
		for _, m := range strings.Split(g[3], ",") {
			if m = strings.TrimSpace(m); m != "" && !names[m] {
				return false
			}
		}
	}
	return found && len(names) > 0
}

// accountRows: the fields of each line of an account file; false when a line has too few.
func accountRows(text string) (rows [][]string, ok bool) {
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, ":")
		if len(f) < 4 {
			return nil, false
		}
		rows = append(rows, f)
	}
	return rows, true
}

// rulesFileTheirs is rules_file_theirs: does a second rules file belong to this person? Only its blocks are taken, so it can
// only refuse more: it may be a link, and their own private group may write it and in its folder. Not theirs: another owner
// (root is fine), or another group may write it or in its folder, or anybody may write it or, without the sticky bit,
// in its folder.
func rulesFileTheirs(path string) bool {
	real := Realpath(path)
	fi, err := os.Stat(real)
	if err != nil {
		return false
	}
	me, err := pfUid()
	if err != nil {
		return false
	}
	// (Windows has no such groups)
	group := func(fi os.FileInfo) bool { return fi.Mode().Perm()&0o020 == 0 || privateGroup(pf.FileGid(fi), me) }
	if runtime.GOOS == "windows" {
		if !pf.OwnedPrivateDir(real, fi, 0o002) { // (it asks the same of a file)
			return false
		}
	} else if !pf.FileOwnedByOrRoot(fi, me) || fi.Mode().Perm()&0o002 != 0 || !group(fi) {
		return false
	}
	for _, d := range rulesFileFolders(path) {
		st, err := os.Stat(d)
		if err != nil {
			return false
		}
		if runtime.GOOS == "windows" {
			if !pf.OwnedPrivateDir(d, st, 0o002) {
				return false
			}
		} else if !pf.FileOwnedByOrRoot(st, me) || (st.Mode().Perm()&0o002 != 0 && st.Mode()&os.ModeSticky == 0) || !group(st) {
			return false
		}
	}
	return true
}

// shutNow refuses everything until the next good reading, tried once per FlowRetryS.
func (fs *FlowSource) shutNow(why string) bool {
	fs.failAt, fs.goneAt, fs.sig = nil, nil, ""
	return fs.apply(nil, nil, "unreadable", why)
}

var openFlows = pf.OpenRegularRead // a test makes it fail

func (fs *FlowSource) missing(now float64) bool {
	if fs.State == "unloaded" || fs.State == "missing" {
		return fs.apply(nil, nil, "missing", "")
	}
	if fs.goneAt == nil {
		fs.goneAt = &now
	}
	if now-*fs.goneAt < FlowGoneS {
		return false // what applied before: the last good list, or everything refused
	}
	had := len(fs.denies) > 0 || fs.why != ""
	fs.failAt, fs.goneAt, fs.sig = nil, nil, ""
	changed := fs.apply(nil, nil, "missing", "")
	fs.goneNote = had
	fs.say(fs.goneText(), "info")
	return changed
}

func (fs *FlowSource) unreadable(now float64) bool {
	fs.goneAt = nil
	if fs.why != "" {
		return false // refuses everything already
	}
	if fs.State == "ok" {
		if fs.failAt == nil {
			fs.failAt = &now
			fs.p.Event("flows_read_failed", "path", fs.path)
		}
		if now-*fs.failAt < FlowReadFailS {
			return false
		}
	}
	fs.failAt, fs.sig = nil, ""
	return fs.apply(nil, nil, "unreadable", BlocksWhyUnreadable)
}

// apply puts a list in force (or, with `why`, refuses everything).
func (fs *FlowSource) apply(nw []*Flow, denies []Deny, state, why string) bool {
	wasState, wasWhy := fs.State, fs.why
	changed := !sameFlows(nw, fs.entries) || !sameDenies(denies, fs.denies) || (why != "") != (wasWhy != "")
	fs.why, fs.denies, fs.entries, fs.State = why, denies, nw, state
	fs.holds.Store(why != "" || len(denies) > 0)
	if state != "missing" {
		fs.goneNote = false
	}
	if changed {
		fs.changes++
		if why == "" { // a file that can't be used now may come back with the same blocks
			fs.book.setNamed(fs.first != nil, denies)
		}
		fs.book.again() // another list of blocks: look at the neighbours again
		fs.moved = nil
	}
	if state != wasState || changed {
		kv := []any{"state", state, "n", len(nw), "path", fs.path}
		if why != "" {
			kv = append(kv, "level", "error", "limit", MaxFlowsBytes)
		}
		fs.p.Event("flows", kv...)
	}
	if why != "" && why != wasWhy {
		fs.say(fs.closedText(), "error")
	} else if wasWhy != "" && state == "ok" {
		fs.say(fmt.Sprintf(BlocksBackText, printable(fs.path)), "info")
	}
	return changed
}

func (fs *FlowSource) closedText() string {
	return fmt.Sprintf(BlocksClosedText, printable(fs.path), fs.why)
}

func (fs *FlowSource) say(text, level string) {
	fs.p.Event("blocks_file", "level", level, "text", text)
}

// NotSent is what this computer's own agent hears when the file is the reason, else "".
func (fs *FlowSource) NotSent() string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.why == "" {
		return ""
	}
	return fmt.Sprintf(BlocksNotSentText, printable(fs.path), fs.why)
}

// Notes is what `a4sx cell diagnose` shows about the blocks, as things are now, and which of it is about a neighbour's files.
func (fs *FlowSource) Notes() (lines, neighbours []string) {
	lines, neighbours = fs.notes()
	if fs.other == nil {
		return lines, neighbours
	}
	more, theirs := fs.other.notes()
	for _, t := range more {
		if !slices.Contains(lines, t) {
			lines = append(lines, t)
		}
	}
	if fs.shut().NotSent() != "" {
		return lines, nil
	}
	return lines, append(neighbours, theirs...)
}

func (fs *FlowSource) notes() (lines, neighbours []string) {
	fs.mu.Lock()
	why, gone, denies := fs.why, fs.goneNote, fs.denies
	closed := fs.closedText()
	fs.mu.Unlock()
	if why != "" {
		return []string{closed}, nil
	}
	if gone {
		lines = append(lines, fs.goneText())
	}
	if len(denies) > 0 {
		fs.book.Fresh()
		neighbours = fs.book.notes(denies)
		lines = append(lines, neighbours...)
		fs.mu.Lock()
		for _, m := range fs.moved {
			lines = append(lines, m.text)
		}
		fs.mu.Unlock()
	}
	return lines, neighbours
}

func (fs *FlowSource) pinDeadlines(entries []*Flow, m float64) {
	wall := nowF()
	pinned := map[string]float64{}
	for _, f := range entries {
		if f.Exp == nil {
			continue
		}
		d, ok := fs.deadlines[f.Key]
		if !ok {
			d = m + (*f.Exp - wall)
		}
		f.Mono = d
		pinned[f.Key] = d
	}
	fs.deadlines = pinned
}

func (fs *FlowSource) snapshot() ([]*Flow, []Deny) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.entries, fs.denies
}

// StateNow is the source's state ("ok", "missing", "invalid", "too_big", "static", ...).
func (fs *FlowSource) StateNow() string {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.State
}

// Live is every flow that has not expired.
func (fs *FlowSource) Live() []*Flow {
	entries, _ := fs.snapshot()
	now, m := nowF(), mono()
	var out []*Flow
	for _, f := range entries {
		if f.live(now, m) {
			out = append(out, f)
		}
	}
	return out
}

// Denied is denied(src, dst): does a local deny refuse src -> dst? THE one place that compares: a cell is one identity with
// several addresses (cellAddresses), and an entry for any of them means it; `*` is every agent, mesh sessions included. Names
// never decide, but for a neighbour whose files can't be read (couldBe). A file of blocks that can't be used refuses every pair.
func (fs *FlowSource) Denied(src, dst Who) bool {
	fs.mu.Lock()
	why, denies := fs.why, fs.denies
	fs.mu.Unlock()
	if why != "" || (fs.other != nil && fs.other.Denied(src, dst)) {
		return true
	}
	if len(denies) == 0 || src.Aid == "" || dst.Aid == "" {
		return false
	}
	sIDs, sBefore := fs.book.Of(src.Aid)
	dIDs, dBefore := fs.book.Of(dst.Aid)
	for _, d := range denies {
		var moved []Who
		side := func(key, label string, who Who, ids, before map[string]bool) bool {
			if key == "*" || ids[key] || fs.book.couldBe(key, label, who) {
				return true
			}
			if before[key] {
				moved = append(moved, who)
				return true
			}
			return false
		}
		if side(d.From, d.FromName, src, sIDs, sBefore) && side(d.To, d.ToName, dst, dIDs, dBefore) {
			for _, who := range moved {
				fs.sayMoved(who)
			}
			return true
		}
	}
	return false
}

func (fs *FlowSource) sayMoved(who Who) {
	name := who.Name
	if who.NoName || name == "" {
		name = fs.p.peerLabel(who.Aid)
	}
	if name == "" {
		name = who.Aid
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, m := range fs.moved {
		if m.aid == who.Aid {
			return
		}
	}
	text := fmt.Sprintf(BlocksMovedText, printable(name), printable(fs.p.Agent))
	fs.moved = append(fs.moved, movedCell{who.Aid, text})
	if len(fs.moved) > 64 {
		fs.moved = fs.moved[1:]
	}
	fs.say(text, "warn")
}

// FromSide is every live flow whose from side matches who.
func (fs *FlowSource) FromSide(who Who) []*Flow {
	var out []*Flow
	for _, f := range fs.Live() {
		if f.side("from", who) {
			out = append(out, f)
		}
	}
	return out
}
