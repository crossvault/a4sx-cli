package proxy

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	bookAgentsMax = 4096
	bookFileMax   = 64 << 10
	bookSeenMax   = 4096
	bookSeenAids  = 8

	blocksIntDigits = 4300 // BLOCKS_INT_DIGITS
)

var meshObjRe = regexp.MustCompile(`^(msh|ins|mbr|fed)_[A-Za-z0-9]{1,64}$`)

type cellFault struct{ path, why string }

type bookFile struct {
	key  pf.StatKey
	mode os.FileMode
	aid  string
}

// cellAddresses is ipc_proxy.py CellAddresses: which addresses belong to one cell. A cell has a local aid (identity.json)
// and, in each mesh, an aid made from its key there; a local deny may name any of them. For this cell and its neighbours on
// this computer they come from this computer's own files, never from what the other side says. For a cell elsewhere: the aids
// seen for one instance id (the registry's records, a verified link), in memory only.
type cellAddresses struct {
	p               *Proxy
	clock           func() float64
	agents, keyRoot string
	mu              sync.Mutex
	local           map[string]string            // folder name -> its local aid: what was read once stays known
	mesh            map[string]map[string]string // folder name -> aid -> mesh id
	former          []map[string]bool            // the addresses of each cell that had a name before another one got it
	faults          map[string]cellFault         // folder name -> what can't be read and never could
	files           map[string]bookFile
	index           map[string]map[string]bool // aid -> the aids of the same cell
	unknown         map[string]bool            // aids no folder here has: never a reason to scan again (index is asked first)
	scans           int
	at              float64
	rev             int
	seen            map[string][]string // instance id -> aids, newest last
	seenOrder       []string
	byAid           map[string]string
	named           map[string]bool    // the addresses the blocks name: seen never drops one of these
	namedBy         [2]map[string]bool // the same for each of the two rules files
}

func newCellAddresses(p *Proxy, clock func() float64) *cellAddresses {
	b := &cellAddresses{p: p, clock: clock, local: map[string]string{}, mesh: map[string]map[string]string{},
		faults: map[string]cellFault{}, files: map[string]bookFile{}, index: map[string]map[string]bool{},
		unknown: map[string]bool{}, at: -1e18, seen: map[string][]string{}, byAid: map[string]string{}}
	if p.localMode && p.State != "" {
		if abs, err := filepath.Abs(p.State); err == nil {
			b.agents = filepath.Dir(filepath.Dir(abs))
		}
	}
	if mc, ok := p.conf["mesh"].(map[string]any); ok {
		b.keyRoot, _ = mc["key_root"].(string)
	}
	return b
}

func notThere(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// read is parse(bytes) of a small regular file of ours ("", "" when there is none), else why it can't be used.
// Read again only when its stat changed, once the file has settled (pf.StatSettled).
func (b *cellAddresses) read(path, tooLarge string, parse func([]byte) (string, string), mask os.FileMode) (aid, why string) {
	now := time.Now()
	li, err := os.Lstat(path)
	if err != nil {
		if notThere(err) {
			delete(b.files, path)
			return "", ""
		}
		return "", BlocksWhyUnreadable
	}
	key := pf.KeyOf(li)
	if hit, ok := b.files[path]; ok && hit.key == key && hit.mode == li.Mode() {
		return hit.aid, ""
	}
	delete(b.files, path) // whatever the read below says, the older value never comes back
	f, err := pf.OpenRegularRead(path)
	if err != nil {
		return "", BlocksWhyUnreadable
	}
	defer f.Close()
	me, err := pf.Uid()
	if err != nil {
		return "", BlocksWhyUnreadable
	}
	fi, err := f.Stat()
	if err != nil {
		return "", BlocksWhyUnreadable
	}
	if !pf.OwnedPrivateFile(f, fi, me, mask) {
		return "", BlocksWhyNotOurs
	}
	raw, err := io.ReadAll(io.LimitReader(f, bookFileMax+1))
	if err != nil {
		return "", BlocksWhyUnreadable
	}
	if len(raw) > bookFileMax {
		return "", tooLarge
	}
	if aid, why = parse(raw); why == "" && pf.StatSettled(li, now) {
		b.files[path] = bookFile{key, li.Mode(), aid}
	}
	return aid, why
}

func identityAid(raw []byte) (string, string) {
	v, why := blocksJSON(raw)
	if why != "" {
		return "", why
	}
	d, _ := v.(map[string]any)
	if aid, _ := d["aid"].(string); fullAid(aid) {
		return aid, ""
	}
	return "", BlocksWhyIdentity
}

func certAid(raw []byte) (string, string) {
	c, err := x509.ParseCertificate(raw)
	if err != nil {
		return "", BlocksWhyCert
	}
	aid, err := mesh.AidFromSPKI(c.RawSubjectPublicKeyInfo)
	if err != nil {
		return "", BlocksWhyCert
	}
	return aid, ""
}

func dirNames(dir string) ([]string, error) {
	d, err := pf.OpenDir(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(bookAgentsMax)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return names, err
}

// scan reads the folders again (each file only when it changed). b.mu is held.
func (b *cellAddresses) scan() {
	b.at = b.clock()
	faults, names := map[string]cellFault{}, map[string]bool{}
	for _, d := range []string{b.agents, b.keyRoot} {
		if d == "" {
			continue
		}
		ns, _ := dirNames(d)
		for _, n := range ns {
			if NameRe.MatchString(n) {
				names[n] = true
			}
		}
	}
	for name := range names {
		if b.agents != "" {
			dir := filepath.Join(b.agents, name)
			path := filepath.Join(dir, "identity.json")
			aid, why := "", ""
			// the file may be group-writable (umask 002): its folder must not be
			if _, err := os.Lstat(path); err == nil && !ourDir(dir) {
				why = BlocksWhyNotOurs
			} else {
				aid, why = b.read(path, BlocksWhyIdentity, identityAid, 0)
			}
			if aid != "" {
				if was := b.local[name]; was != "" && was != aid { // another cell has this name now: the mesh addresses were
					b.nameChanged(name) // the earlier one's; the files say which are its own
				}
				b.local[name] = aid
			} else if why != "" && b.local[name] == "" {
				faults[name] = cellFault{path, why}
			}
		}
		if b.keyRoot != "" {
			b.scanKeys(name, faults)
		}
	}
	index := map[string]map[string]bool{}
	all := map[string]bool{}
	for n := range b.local {
		all[n] = true
	}
	for n := range b.mesh {
		all[n] = true
	}
	groups := slices.Clone(b.former)
	for n := range all {
		groups = append(groups, b.group(n))
	}
	for _, g := range groups { // one certificate in two folders: its aid belongs to both
		for a := range g {
			if index[a] == nil {
				index[a] = map[string]bool{}
			}
			for x := range g {
				index[a][x] = true
			}
		}
	}
	if len(b.unknown) > bookSeenMax {
		b.unknown = map[string]bool{}
	}
	for a := range b.byAid { // a cell's files exist before it appears in the mesh: this scan answers for every aid seen there until now
		if index[a] == nil {
			b.unknown[a] = true
		}
	}
	b.scans++
	if !sameIndex(index, b.index) || !sameFaults(faults, b.faults) {
		b.index, b.faults = index, faults
		b.rev++
	}
}

func meet(a, b map[string]bool) bool {
	for x := range a {
		if b[x] {
			return true
		}
	}
	return false
}

// group: the addresses of the cell `name`. One that shares an address with a former cell is that cell (renamed, or with a
// new identity.json): it has that one's addresses too.
func (b *cellAddresses) group(name string) map[string]bool {
	g := map[string]bool{}
	if a := b.local[name]; a != "" {
		g[a] = true
	}
	for a := range b.mesh[name] {
		g[a] = true
	}
	for more, used := true, make([]bool, len(b.former)); more; {
		more = false
		for i, f := range b.former {
			if !used[i] && meet(f, g) {
				used[i], more = true, true
				maps.Copy(g, f)
			}
		}
	}
	return g
}

// nameChanged: another cell gets the folder `name`: what is known of the one before stays together, under no name.
func (b *cellAddresses) nameChanged(name string) {
	g := b.group(name)
	delete(b.mesh, name)
	b.former = append(slices.DeleteFunc(b.former, func(f map[string]bool) bool { return meet(f, g) }), g)
	if len(b.former) > bookAgentsMax { // the oldest one no block names
		if i := slices.IndexFunc(b.former, func(f map[string]bool) bool { return !meet(f, b.named) }); i >= 0 {
			b.former = slices.Delete(b.former, i, i+1)
		}
	}
}

func ourDir(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	return pf.OwnedPrivateDir(dir, fi, 0o022)
}

func sameIndex(a, b map[string]map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || !sameSet(v, w) {
			return false
		}
	}
	return true
}

func sameFaults(a, b map[string]cellFault) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || v != w {
			return false
		}
	}
	return true
}

func (b *cellAddresses) scanKeys(name string, faults map[string]cellFault) {
	fault := func(path, why string) {
		if _, has := faults[name]; !has {
			faults[name] = cellFault{path, why}
		}
	}
	base := filepath.Join(b.keyRoot, name, "mesh")
	mids, err := dirNames(base)
	if err != nil {
		if !notThere(err) && b.mesh[name] == nil {
			fault(base, BlocksWhyUnreadable)
		}
		return
	}
	sort.Strings(mids)
	for _, mid := range mids {
		if !meshObjRe.MatchString(mid) {
			continue
		}
		path := filepath.Join(base, mid, "cert.der")
		aid, why := b.read(path, BlocksWhyCert, certAid, 0o077)
		if aid != "" {
			if b.mesh[name] == nil {
				b.mesh[name] = map[string]string{}
			}
			b.mesh[name][aid] = mid
			continue
		}
		known := false
		for _, m := range b.mesh[name] {
			known = known || m == mid
		}
		if why != "" && !known {
			fault(path, why)
		}
	}
}

// fresh scans when it is due: every FlowFullS, at once for an aid never looked up, soon while a folder can't be read.
func (b *cellAddresses) fresh(aid string) {
	age := b.clock() - b.at
	if age >= FlowFullS || (len(b.faults) > 0 && age >= FlowRetryS) ||
		(aid != "" && b.index[aid] == nil && !b.unknown[aid]) {
		b.scan()
		if aid != "" && b.index[aid] == nil {
			b.unknown[aid] = true
		}
	}
}

// Fresh scans when it is due.
func (b *cellAddresses) Fresh() {
	b.mu.Lock()
	b.fresh("")
	b.mu.Unlock()
}

func (b *cellAddresses) again() {
	b.mu.Lock()
	b.at = -1e18
	b.mu.Unlock()
}

// Rev goes up with every change of what the folders say or of a cell's addresses.
func (b *cellAddresses) Rev() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.rev
}

// setNamed takes the addresses the blocks in force name, of our rules file or of the second one.
func (b *cellAddresses) setNamed(second bool, denies []Deny) {
	named := map[string]bool{}
	for _, d := range denies {
		named[d.From], named[d.To] = true, true
	}
	delete(named, "*")
	i := 0
	if second {
		i = 1
	}
	b.mu.Lock()
	b.namedBy[i] = named
	b.named = maps.Clone(named)
	maps.Copy(b.named, b.namedBy[1-i])
	b.mu.Unlock()
}

// holds: must `iid` keep `aid`: a block names it, or another address of the same cell here, and no other id has it by now?
// b.mu is held.
func (b *cellAddresses) holds(iid, aid string) bool {
	return b.byAid[aid] == iid && (b.named[aid] || meet(b.index[aid], b.named))
}

func (b *cellAddresses) holdsAny(iid string) bool {
	return slices.ContainsFunc(b.seen[iid], func(a string) bool { return b.holds(iid, a) })
}

func (b *cellAddresses) drop(iid, aid string) {
	if b.byAid[aid] == iid {
		delete(b.byAid, aid)
	}
}

// Remember: the registry's record or a verified link names `aid` for the instance `iid`.
func (b *cellAddresses) Remember(iid, aid string) {
	if iid == "" || !AidRe.MatchString(aid) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	have, known := b.seen[iid]
	if known {
		for i, x := range b.seenOrder {
			if x == iid {
				b.seenOrder = append(b.seenOrder[:i], b.seenOrder[i+1:]...)
				break
			}
		}
	}
	b.seenOrder = append(b.seenOrder, iid)
	if !inList(aid, have) {
		have = append(append([]string{}, have...), aid)
		for len(have) > bookSeenAids {
			i := 0
			for i < len(have)-1 && b.holds(iid, have[i]) {
				i++
			}
			if i == len(have)-1 {
				break
			}
			b.drop(iid, have[i])
			have = append(have[:i], have[i+1:]...)
		}
		b.seen[iid] = have
		if len(have) > 1 {
			b.rev++
		}
	}
	b.byAid[aid] = iid
	for len(b.seenOrder) > bookSeenMax {
		i := 0
		for i < len(b.seenOrder)-1 && b.holdsAny(b.seenOrder[i]) {
			i++
		}
		if i == len(b.seenOrder)-1 {
			break
		}
		old := b.seenOrder[i]
		b.seenOrder = append(b.seenOrder[:i], b.seenOrder[i+1:]...)
		for _, a := range b.seen[old] {
			b.drop(old, a)
		}
		delete(b.seen, old)
	}
}

// Of is (every address of the cell `aid`, the ones it had before under the same instance id).
func (b *cellAddresses) Of(aid string) (ids, before map[string]bool) {
	ids, before = map[string]bool{aid: true}, map[string]bool{}
	own := []string{b.p.Aid}
	if b.p.mesh != nil && b.p.mesh.Ident != nil {
		own = append(own, b.p.mesh.Ident.Aid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fresh(aid)
	add := func(a string) {
		ids[a] = true
		for x := range b.index[a] {
			ids[x] = true
		}
	}
	add(aid)
	for _, a := range own {
		if a != "" && ids[a] {
			for _, o := range own {
				if o != "" {
					add(o)
				}
			}
			break
		}
	}
	for id := range ids { // a cell that moved here: any of its addresses leads to the one it had elsewhere
		for _, a := range b.seen[b.byAid[id]] {
			if !ids[a] {
				before[a] = true
			}
			for x := range b.index[a] { // a neighbour that moved: its earlier mesh address leads to the local one it had here
				if !ids[x] {
					before[x] = true
				}
			}
		}
	}
	return ids, before
}

// ours: may `aid` be a cell of this computer's person? Every session that isn't in the mesh is; one in the mesh says so. It
// asks the proxy, so never while b.mu is held.
func (b *cellAddresses) ours(aid string) bool { return !b.p.isMeshAid(aid) || b.p.samePerson(aid) }

// means: could a deny's side (key, its label) mean the neighbour `name`, some of whose files can't be read? `ours` is ours(key).
// b.mu is held.
func (b *cellAddresses) means(key, label, name string, ours bool) bool {
	if key == "*" {
		return false
	}
	if _, ok := b.mesh[name][key]; ok || b.local[name] == key {
		return true
	}
	return ours && label == name && b.index[key] == nil
}

// couldBe: a deny's side against a cell that may be a neighbour whose files can't be read. The one place where a name
// decides, only among this person's own cells and only towards refusing.
func (b *cellAddresses) couldBe(key, label string, who Who) bool {
	b.mu.Lock()
	none := len(b.faults) == 0
	b.mu.Unlock()
	if none {
		return false
	}
	name, ours := who.Name, b.ours(key)
	if who.NoName {
		name = b.p.peerLabel(who.Aid)
	}
	b.mu.Lock()
	byName := false
	for n := range b.faults {
		if !b.means(key, label, n, ours) {
			continue
		}
		if _, ok := b.mesh[n][who.Aid]; ok || b.local[n] == who.Aid {
			b.mu.Unlock()
			return true
		}
		byName = byName || (name == n && b.index[who.Aid] == nil)
	}
	b.mu.Unlock()
	return byName && b.ours(who.Aid)
}

// notes: the text for every neighbour a deny could mean and whose files can't be read.
func (b *cellAddresses) notes(denies []Deny) []string {
	b.mu.Lock()
	none := len(b.faults) == 0
	b.mu.Unlock()
	if none {
		return nil
	}
	ours := map[string]bool{}
	for _, d := range denies {
		ours[d.From], ours[d.To] = b.ours(d.From), b.ours(d.To)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	names := make([]string, 0, len(b.faults))
	for n := range b.faults {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		f := b.faults[n]
		for _, d := range denies {
			if b.means(d.From, d.FromName, n, ours[d.From]) || b.means(d.To, d.ToName, n, ours[d.To]) {
				out = append(out, fmt.Sprintf(BlocksNeighbourText, printable(n), printable(f.path), f.why, printable(n)))
				break
			}
		}
	}
	return out
}

// printable is mesh_printable: every character that isn't printable becomes a space.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if isPrintable(r) {
			return r
		}
		return ' '
	}, s)
}

func (p *Proxy) isMeshAid(aid string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.meshAids[aid]
}

// peerLabel is peer_label: the name of the mesh session `aid`: its route's, else the registry's record's.
func (p *Proxy) peerLabel(aid string) string {
	p.mu.Lock()
	rt := p.routes[aid]
	p.mu.Unlock()
	if rt != nil {
		return rt.Name
	}
	if p.mesh != nil {
		name, _ := p.mesh.PeerOfAid(aid)
		return name
	}
	return ""
}

// samePerson is same_person: does the mesh session `aid` belong to this cell's own person? The verified link's member, else
// the registry's `own` mark.
func (p *Proxy) samePerson(aid string) bool {
	if p.mesh == nil {
		return false
	}
	var ml *mesh.MeshLink
	p.mu.Lock()
	if rt := p.routes[aid]; rt != nil && rt.Link != nil && rt.Link.Mesh {
		ml = rt.Link.MeshLink
	}
	p.mu.Unlock()
	if _, _, mbr, ok := p.mesh.GrantsIdentity(aid, ml); ok && mbr != "" {
		return mbr == p.mesh.OwnMbr()
	}
	_, own := p.mesh.PeerOfAid(aid)
	return own
}

// blocksJSON reads this computer's own files as Python's blocks_json does (UTF-8, a byte order mark is fine): the value, or the
// kind of fault. Never the reader's own words: they can quote the file.
func blocksJSON(raw []byte) (any, string) {
	text := strings.TrimPrefix(string(raw), "\ufeff")
	v, line, utf8OK := pyjson.LoadsLine([]byte(text))
	switch {
	case !utf8OK:
		return nil, BlocksWhyEncoding
	case line > 0:
		return nil, fmt.Sprintf(BlocksWhyJSON, line)
	case longInt([]byte(text)):
		return nil, BlocksWhyInvalid
	}
	return v, ""
}

// longInt: does valid JSON hold a whole number of more than blocksIntDigits digits? Python refuses to read one.
func longInt(raw []byte) bool {
	run := 0
	for _, c := range raw {
		if c < '0' || c > '9' {
			run = 0
		} else if run++; run > blocksIntDigits {
			break
		}
	}
	if run <= blocksIntDigits {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		t, err := dec.Token()
		if err != nil {
			return false
		}
		if n, ok := t.(json.Number); ok && !strings.ContainsAny(string(n), ".eE") &&
			len(strings.TrimPrefix(string(n), "-")) > blocksIntDigits {
			return true
		}
	}
}

// CellAddresses is, for every aid of a cell of this computer, all aids of the same cell (amdx's _mesh_cell_addresses): what a
// display needs to compare a deny as the proxy does. `agents`: the folder with one folder for each agent.
func CellAddresses(agents, keyRoot string) map[string]map[string]bool {
	b := newCellAddresses(&Proxy{}, mono)
	b.agents, b.keyRoot = agents, keyRoot
	b.scan()
	return b.index
}
