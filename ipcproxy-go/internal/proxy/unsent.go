package proxy

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	unsentFile      = "unsent.json"
	unsentWriteS    = 1.0     // written at most this often, and only when it changed
	unsentMax       = 1000    // messages named; of more only how many
	unsentFileMax   = 1 << 20 // bytes read
	unsentRetryS    = 5.0     // a session that doesn't take the notice: again after 5, 10, 20 ... 60 s
	unsentRetryMaxS = 60.0
	unsentTimesMax  = 5 // more messages to one cell: from the first to the last
	unsentCellsMax  = 8 // more cells: the rest only as a number
)

// unsentMaybe (UNSENT_MAYBE): the last result of a message that nobody was told of: did it surely not arrive (false), or
// may it have (true)?
var unsentMaybe = map[string]bool{"dropped": false, "refused": false, "denied": false, "expired": false, "untracked": false,
	"lost": true, "unconfirmed": true}

// unsentTogether (UNSENT_TOGETHER): of the false ones, those with these reasons are told together (unsentText: "send it
// again"); every other one, a refusal say, in its own words, which may ask for the opposite.
var unsentTogether = map[string]bool{"proxy_stopping": true, "queue_ttl": true, "ttl": true, "queue_overflow": true}

// unsentEnt is one message in unsentFile. Maybe: it may have arrived. Ended: it had this result before the stop, or for
// another reason. Text: a4sx's own words for it (unsentTogether), Short: their short form.
type unsentEnt struct {
	ID    string `json:"id"`
	To    string `json:"to"`
	At    int64  `json:"at"`
	Maybe bool   `json:"maybe,omitempty"`
	Ended bool   `json:"ended,omitempty"`
	Text  string `json:"text,omitempty"`
	Short string `json:"short,omitempty"`
}

// ownWords is unsent_words: e with its own words only where they are a4sx's fixed text.
func (e unsentEnt) ownWords() unsentEnt {
	t, ok := senderNoticeText(e.Text)
	if e.Text = t; !ok {
		e.Text, e.Short = "", ""
	}
	if len([]rune(e.Short)) >= noticeShortLineMax || strings.ContainsFunc(e.Short, func(r rune) bool { return !isPrintable(r) }) {
		e.Short = ""
	}
	return e
}

type unsentDoc struct {
	V    int         `json:"v"`
	Cell *string     `json:"cell"`
	Msgs []unsentEnt `json:"msgs"`
	More int         `json:"more,omitempty"`
}

// newUnsentEnt is unsent_ent. atMs: when it was sent; 0: its id says it (ULID).
func newUnsentEnt(mid, to string, atMs int64, maybe bool) unsentEnt {
	if atMs == 0 && len(mid) >= 10 {
		for _, c := range mid[:10] {
			d := strings.IndexRune(Crockford, c)
			if d < 0 {
				atMs = 0
				break
			}
			atMs = atMs*32 + int64(d)
		}
	}
	if atMs == 0 {
		atMs = nowMs()
	}
	return unsentEnt{ID: mid, To: to, At: atMs / 1000, Maybe: maybe}
}

// unsentTimes is _unsent_times: "14:05, 14:07", with the date where it isn't the day before it in the list (the first:
// today).
func unsentTimes(ats []int64, now time.Time) string {
	const day = "2006-01-02"
	last, out := now.UTC().Format(day), []string(nil)
	for _, at := range slices.Sorted(slices.Values(ats)) {
		t := time.Unix(at, 0).UTC()
		s := t.Format("15:04")
		if d := t.Format(day); d != last {
			last, s = d, d+" "+s
		} else if len(out) > 0 && strings.HasSuffix(out[len(out)-1], s) {
			continue
		}
		out = append(out, s)
	}
	if len(out) > unsentTimesMax {
		return pyFormat(UnsentTexts["from_to"], map[string]string{"a": out[0], "b": out[len(out)-1]})
	}
	return strings.Join(out, ", ")
}

// unsentText is unsent_text: what a stop left unsent, as a notice, and its short form. more: that many beside ents.
func unsentText(ents []unsentEnt, more int, now time.Time) (text, short string) {
	ents = slices.Clone(ents)
	slices.SortStableFunc(ents, func(a, b unsentEnt) int { return cmp.Compare(a.At, b.At) })
	var parts, forms []string
	total := 0
	for _, maybe := range []bool{false, true} {
		var names []string
		by, n, form, ended := map[string][]int64{}, 0, "not_sent", false
		if maybe {
			form = "maybe"
		}
		for _, e := range ents {
			if e.Maybe == maybe {
				ended = ended || e.Ended
				if by[e.To] == nil {
					names = append(names, e.To)
				}
				by[e.To] = append(by[e.To], e.At)
				n++
			}
		}
		if !maybe {
			n += more
		}
		if n == 0 {
			continue
		}
		if ended {
			if form = "ended"; maybe {
				form = "ended_maybe"
			}
		}
		var items []string
		left := n
		for i, to := range names[:min(len(names), unsentCellsMax)] {
			key := "next"
			if i == 0 {
				if key = "first"; len(by[to]) == 1 {
					key = "first_one"
				}
			}
			items = append(items, pyFormat(UnsentTexts[key], map[string]string{"n": strconv.Itoa(len(by[to])), "p": to,
				"at": unsentTimes(by[to], now)}))
			left -= len(by[to])
		}
		if left > 0 {
			key := "rest"
			if len(items) == 0 {
				key = "short_n"
			}
			items = append(items, pyFormat(UnsentTexts[key], map[string]string{"n": strconv.Itoa(left)}))
		}
		total += n
		forms = append(forms, form+"_short")
		if n == 1 {
			form += "_one"
		}
		parts = append(parts, pyFormat(UnsentTexts[form], map[string]string{"list": strings.Join(items, ", ")}))
	}
	if len(parts) == 0 {
		return "", ""
	}
	if len(forms) > 1 || UnsentTexts[forms[0]] == "" {
		forms[0] = "any_short"
	}
	count := UnsentTexts["short_one"]
	if total > 1 {
		count = pyFormat(UnsentTexts["short_n"], map[string]string{"n": strconv.Itoa(total)})
	}
	return strings.Join(parts, " "), pyFormat(UnsentTexts[forms[0]], map[string]string{"n": count})
}

// unsent (class Unsent) is this cell's messages that didn't arrive and that nobody was told of yet (unsentNow), by name, time
// and id, never with their text (one that was refused with a4sx's words for that): unsentFile in the cell's 0700 mesh key dir,
// next to deliveries.json. They are in memory only and end with this a4sx. The file is kept up to date while there are some,
// so that a crash is told too; an orderly stop leaves in it what couldn't go out any more and what no session was there to
// hear of. The next start tells the session once.
type unsent struct {
	p     *Proxy
	path  string
	mu    sync.Mutex      // the main loop, a drain and the stop; taken before the proxy's, never while that one is held
	cell  string          // this cell, as its launch names it; "": its registration does (know)
	whose string          // the cell that the file is of
	doc   *string         // what the file holds; nil: not written by this run yet
	sure  map[string]bool // the cells that it says "not sent" of, about a message that waits
	at    float64
	owed  atomic.Bool // it changed, but was written less than unsentWriteS ago
	bad   bool
	nid   string // the notice's id, until it is told
	tryAt float64
	fails int
	old   []unsentEnt // left by the run before, not told yet
	more  int

	// under the proxy's mu: our msg_id -> it didn't arrive, and nobody heard of it (noteEnd); and how many more of them there
	// are than it names
	untold  *OMap[string, unsentEnt]
	unnamed int
}

// newUnsent: cell is the one of the launch, "" when that names none. Not what stands in instance.json: that may be a removed
// cell that had this name here.
func newUnsent(p *Proxy, folder, cell string) *unsent {
	u := &unsent{p: p, path: filepath.Join(folder, unsentFile), at: -1e18, tryAt: -1e18, untold: NewOMap[string, unsentEnt]()}
	if err := u.read(); err != nil && !errors.Is(err, os.ErrNotExist) {
		p.Event("unsent_unread", "error", pf.PyErrName(err))
	}
	if cell != "" {
		u.know(cell)
	}
	ents, _ := os.ReadDir(folder)
	for _, e := range ents { // a hard end in the middle of a write left them
		if strings.HasPrefix(e.Name(), unsentFile+".") && strings.HasSuffix(e.Name(), ".tmp") {
			_ = os.Remove(filepath.Join(folder, e.Name()))
		}
	}
	return u
}

func (u *unsent) read() error {
	f, err := pf.OpenRegularRead(u.path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, unsentFileMax))
	if err != nil {
		return err
	}
	var d unsentDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return err
	}
	if d.V != 1 || d.Cell == nil {
		return nil
	}
	own := 0
	for _, e := range d.Msgs[:min(len(d.Msgs), unsentMax)] {
		if !NameRe.MatchString(e.To) || !MsgIDRe.MatchString(e.ID) || strings.Contains(e.To+e.ID, "\n") ||
			e.At <= 0 || e.At >= 1<<33 {
			continue
		}
		if e = e.ownWords(); e.Text != "" {
			if own++; own > KeptNoticesMax { // (the file has a limit)
				e.Text, e.Short = "", ""
			}
		}
		u.old = append(u.old, e)
	}
	u.more, u.whose = min(max(d.More, 0), 1<<31), *d.Cell
	return nil
}

// know: which cell this is. What another one left that had this name here is told to nobody.
func (u *unsent) know(cell string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.whose != cell {
		u.old, u.more = nil, 0
	}
	u.cell, u.whose = cell, cell
}

// tick is one pass of the main loop, which goes on beside a stop. Without a cell the file stays as it is, and nothing can
// wait yet.
func (u *unsent) tick() {
	if !u.p.leaving.Load() {
		u.tell()
	}
	u.write(false)
}

// write: what nobody was told of yet, when that changed: at most every unsentWriteS, or now.
func (u *unsent) write(now bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.cell == "" {
		return
	}
	ents, unnamed := u.p.unsentNow()
	d := unsentDoc{V: 1, Cell: &u.cell, Msgs: append(slices.Clone(u.old), ents...), More: u.more + unnamed}
	if n := len(d.Msgs) - unsentMax; n > 0 {
		d.Msgs, d.More = d.Msgs[:unsentMax], d.More+n
	}
	doc := ""
	if len(d.Msgs) > 0 || d.More > 0 {
		if d.Msgs == nil {
			d.Msgs = []unsentEnt{}
		}
		b, _ := json.Marshal(d)
		doc = string(b)
	}
	t := mono()
	u.owed.Store(u.doc == nil || *u.doc != doc)
	if !u.owed.Load() || !now && t-u.at < unsentWriteS {
		return
	}
	u.at = t
	if err := u.put(doc); err != nil {
		if !u.bad { // said once, however often it is tried
			u.p.Event("unsent_unwritten", "error", pf.PyErrName(err))
		}
		u.bad = true
		return
	}
	u.sure, u.bad = map[string]bool{}, false
	for _, e := range ents {
		if !e.Maybe && !e.Ended {
			u.sure[e.To] = true
		}
	}
	u.owed.Store(false)
}

// put (u.mu held): doc into the file; "": no file. When it can't be written (a full disk), the old one goes first: it would
// tell of messages that have arrived since, and its room is often enough for the new one.
func (u *unsent) put(doc string) error {
	write := func() error {
		if err := fsx.WritePrivateReplace(u.path+"."+TokenHex(8)+".tmp", u.path, doc); err != nil {
			return err
		}
		u.doc = &doc
		return nil
	}
	if doc != "" {
		err := write()
		if err == nil {
			return nil
		}
		if _, there := os.Lstat(u.path); there != nil {
			return err
		}
	}
	if err := os.Remove(u.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	u.doc, u.sure = new(string), nil
	if doc == "" {
		return nil
	}
	return write()
}

// goes: the first message that waits for target is about to leave. From here on it may have arrived when this a4sx ends hard,
// so the note says so before.
func (u *unsent) goes(target string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	sure := u.sure[target]
	u.mu.Unlock()
	if sure {
		u.write(true)
	}
}

// owe: the kept notice nid was given up: no session came for too long, or none that took it. If its message didn't arrive,
// that is told like what a stop left.
func (u *unsent) owe(nid string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.p.mu.Lock()
	e, ok := u.untold.Pop(noticeMid(nid))
	u.p.mu.Unlock()
	if ok && len(u.old) < unsentMax {
		u.old = append(u.old, e)
	} else if ok {
		u.more++
	}
}

// tell is what the run before left (and owe), once this cell's session is there: one notice for all, and one for each that
// has its own words, a pass of the main loop each. One that may have arrived isn't said again; one that wasn't taken stays in
// the file and is tried again, at the latest at the next start.
func (u *unsent) tell() {
	p, t := u.p, mono()
	u.mu.Lock()
	if u.cell == "" || t < u.tryAt || len(u.old) == 0 && u.more == 0 {
		u.mu.Unlock()
		return
	}
	u.tryAt = t + 1
	if u.nid == "" {
		u.nid = "unsent-" + ULID()
	}
	nid, more := u.nid, u.more
	ents := slices.DeleteFunc(slices.Clone(u.old), func(e unsentEnt) bool { return e.Text != "" })
	text, short := unsentText(ents, more, time.Now())
	if text = fmt.Sprintf(ProxyNoticeText, text, Marker(nid)); len(ents) == 0 && more == 0 { // one that has its own words
		ents = slices.Clone(u.old[:1])
		text, short = ents[0].Text, ents[0].Short
	}
	u.mu.Unlock()
	p.mu.Lock()
	sock := p.noteSock
	p.mu.Unlock()
	if sock == "" && p.usesMirrors() || p.Harness() == nil {
		return
	}
	info, told := &deliverInfo{}, true
	if p.noticesInMemory() { // there a notice is only shown to a chat that asks for it: this one also with its next call
		var names []string
		for _, e := range ents {
			if !slices.Contains(names, e.To) && len(names) < unsentCellsMax {
				names = append(names, e.To)
			}
		}
		told = p.recordSendRefusal(nid, strings.Join(names, ", "), "proxy_stopping", text)
	}
	told = told && p.Deliver(ProxyNoticeLabel, sock, "prompting", text, nid,
		deliverOpts{notice: true, info: info, short: short, quiet: true})
	u.mu.Lock()
	if !told && !info.Uncertain {
		u.tryAt = t + min(unsentRetryMaxS, unsentRetryS*float64(int(1)<<min(u.fails, 8)))
		u.fails++
		u.mu.Unlock()
		return
	}
	said := map[string]bool{}
	for _, e := range ents {
		said[e.ID] = true
	}
	u.old = slices.DeleteFunc(slices.Clone(u.old), func(e unsentEnt) bool { return said[e.ID] })
	u.more, u.nid, u.fails, u.tryAt = max(0, u.more-more), "", 0, t
	u.mu.Unlock()
	p.Event("unsent_told", "id", nid, "n", len(ents)+more)
	u.write(true)
}

// unsentTick is one pass of the main loop.
func (p *Proxy) unsentTick() {
	if p.unsent == nil {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			p.Event("unsent_error", "error", "Exception")
		}
	}()
	p.unsent.tick()
}

// noticesInMemory: this kind of chat reads a4sx's notices from this program's memory when it asks for its status (agy-attach,
// mcp-attach): with the program they are gone, read or not.
func (p *Proxy) noticesInMemory() bool { return !p.usesMirrors() }

// noticeMid is the id of our message that a notice is about: its own id ends with it.
func noticeMid(nid string) string { return nid[strings.LastIndexByte(nid, '-')+1:] }

// noteEnd is _note_end: the notice text about one of our messages (its id ends nid) was told, or found nobody. A message that
// didn't arrive is kept in mind, by name, time and id, until somebody was told: unsent has it on the disk, so it outlives this
// program.
func (p *Proxy) noteEnd(nid string, told bool, text, short string) {
	if p.unsent == nil || strings.HasPrefix(nid, "old-") { // (about a cell that never confirms, not about this message)
		return
	}
	mid, untold := noticeMid(nid), p.unsent.untold
	p.mu.Lock()
	defer p.mu.Unlock()
	defer p.wakeWatch() // noted at once
	r := p.lastEndLocked(mid)
	if told {
		untold.Pop(mid)
		if r != nil {
			if _, end := unsentMaybe[r.Status]; end { // its drain may still wait for an answer
				maps.DeleteFunc(p.inHand, func(_ string, it *queueItem) bool { return it.mid == mid })
			}
		}
		return
	}
	if r == nil {
		return
	}
	untold.Pop(mid) // its last result counts: it may wait again, or have arrived after all
	maybe, ok := unsentMaybe[r.Status]
	to, _ := r.Peer.(string)
	if !ok || to == "" || r.stored {
		return
	}
	e := newUnsentEnt(mid, to, 0, maybe)
	e.Ended = !p.stopping.Load()
	if !maybe && !unsentTogether[r.Reason] {
		own := 0
		untold.Each(func(_ string, x unsentEnt) {
			if x.Text != "" {
				own++
			}
		})
		if e.Ended, e.Text, e.Short = true, text, short; own >= KeptNoticesMax {
			e.Text, e.Short = "", ""
		}
		e = e.ownWords()
	}
	untold.Set(mid, e)
	if untold.Len() > unsentMax {
		untold.PopFront()
		p.unsent.unnamed++
	}
}

// lastEndLocked is the last result of our message mid (p.mu held), nil when it isn't known.
func (p *Proxy) lastEndLocked(mid string) *deliveryRow {
	for i := len(p.deliveries) - 1; i >= 0; i-- {
		if r := &p.deliveries[i]; r.Dir == "out" && r.MsgID == any(mid) {
			return r
		}
	}
	return nil
}

// statusRead: the chat got this status, and with it the notices that are in memory only: now they are told.
func (p *Proxy) statusRead(st pyjson.Obj) {
	v, _ := st.Get("notices")
	ns, _ := v.([]any)
	for _, n := range ns {
		o, _ := n.(pyjson.Obj)
		id, _ := o.Get("msg_id")
		if s, ok := id.(string); ok {
			p.noteEnd(s, true, "", "")
		}
	}
}

// unsentNow is unsent_now: our messages that nobody was told of and that didn't arrive, or not that we know: those that wait,
// one that a drain has in hand, those that are out without an answer for over a second (at the end of a stop: all), and those
// that ended so with nobody there to hear of it (noteEnd), with how many more of these there are. Maybe: it may have gone out by
// the time a crash is told of, or went out before.
func (p *Proxy) unsentNow() ([]unsentEnt, int) {
	now := mono()
	p.mu.Lock()
	defer p.mu.Unlock()
	names := make([]string, 0, len(p.queues))
	for name := range p.queues {
		names = append(names, name)
	}
	slices.Sort(names)
	var out []unsentEnt
	seen := map[string]bool{}
	add := func(e unsentEnt) {
		if !seen[e.ID] {
			seen[e.ID] = true
			out = append(out, e)
		}
	}
	for _, name := range names {
		_, live := p.byName[name] // it goes any moment; without a session at the latest at the stop
		for _, it := range p.queues[name] {
			add(newUnsentEnt(it.mid, name, it.firstT, live || p.draining[name] || it.race || p.resentLocked(it.mid, it.resentOnce)))
		}
	}
	p.unsent.untold.Each(func(_ string, e unsentEnt) { add(e) })
	names = names[:0]
	for name := range p.inHand {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		add(newUnsentEnt(p.inHand[name].mid, name, p.inHand[name].firstT, true))
	}
	p.dstate.Each(func(mid string, st *dstate) {
		if st.state == "sent" && st.caps && (p.stopping.Load() || now-st.t > 1) {
			add(newUnsentEnt(mid, st.to, 0, true))
		}
	})
	return out, p.unsent.unnamed
}

// unsentAtStop is _unsent_at_stop, the note's last state: what the stop leaves that nobody was told of.
func (p *Proxy) unsentAtStop() {
	if p.unsent == nil {
		return
	}
	p.unsent.mu.Lock()
	cell := p.unsent.cell
	p.unsent.mu.Unlock()
	if cell == "" && p.mesh != nil && p.mesh.IID != "" { // stopped before the registration: the cell it was last
		p.unsent.know(p.mesh.IID)
	}
	p.unsent.write(true)
}
