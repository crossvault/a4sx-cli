package proxy

import (
	"bufio"
	"container/list"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// OMap is an insertion-ordered map (collections.OrderedDict): Set appends a new key (an existing one keeps its
// place), MoveToEnd, PopFront.
type OMap[K comparable, V any] struct {
	l *list.List
	m map[K]*list.Element
}

type omEntry[K comparable, V any] struct {
	k K
	v V
}

// NewOMap makes an empty ordered map.
func NewOMap[K comparable, V any]() *OMap[K, V] {
	return &OMap[K, V]{l: list.New(), m: map[K]*list.Element{}}
}

func (o *OMap[K, V]) Len() int { return len(o.m) }

func (o *OMap[K, V]) Get(k K) (V, bool) {
	if e, ok := o.m[k]; ok {
		return e.Value.(*omEntry[K, V]).v, true
	}
	var zero V
	return zero, false
}

func (o *OMap[K, V]) Set(k K, v V) {
	if e, ok := o.m[k]; ok {
		e.Value.(*omEntry[K, V]).v = v
		return
	}
	o.m[k] = o.l.PushBack(&omEntry[K, V]{k, v})
}

func (o *OMap[K, V]) MoveToEnd(k K) {
	if e, ok := o.m[k]; ok {
		o.l.MoveToBack(e)
	}
}

func (o *OMap[K, V]) MoveToFront(k K) {
	if e, ok := o.m[k]; ok {
		o.l.MoveToFront(e)
	}
}

func (o *OMap[K, V]) Pop(k K) (V, bool) {
	if e, ok := o.m[k]; ok {
		delete(o.m, k)
		o.l.Remove(e)
		return e.Value.(*omEntry[K, V]).v, true
	}
	var zero V
	return zero, false
}

func (o *OMap[K, V]) PopFront() (K, V, bool) {
	e := o.l.Front()
	if e == nil {
		var k K
		var v V
		return k, v, false
	}
	en := e.Value.(*omEntry[K, V])
	delete(o.m, en.k)
	o.l.Remove(e)
	return en.k, en.v, true
}

func (o *OMap[K, V]) Front() (K, V, bool) {
	e := o.l.Front()
	if e == nil {
		var k K
		var v V
		return k, v, false
	}
	en := e.Value.(*omEntry[K, V])
	return en.k, en.v, true
}

// Each calls fn for every entry, oldest first (fn must not change the map).
func (o *OMap[K, V]) Each(fn func(K, V)) {
	for e := o.l.Front(); e != nil; e = e.Next() {
		en := e.Value.(*omEntry[K, V])
		fn(en.k, en.v)
	}
}

// Keys in order.
func (o *OMap[K, V]) Keys() []K {
	out := make([]K, 0, len(o.m))
	o.Each(func(k K, _ V) { out = append(out, k) })
	return out
}

// Values in order.
func (o *OMap[K, V]) Values() []V {
	out := make([]V, 0, len(o.m))
	o.Each(func(_ K, v V) { out = append(out, v) })
	return out
}

// Bucket is a token bucket on monotonic time: `burst` at once, refilled at `per_min` per minute.
type Bucket struct {
	mu     sync.Mutex
	burst  float64
	perS   float64
	tokens float64
	t      float64
	now    func() float64
}

// NewBucket is Bucket(burst, per_min).
func NewBucket(burst, perMin int) *Bucket {
	return newBucketOn(mono, burst, float64(perMin))
}

func newBucketOn(now func() float64, burst int, perMin float64) *Bucket {
	return &Bucket{burst: float64(burst), perS: perMin / 60.0, tokens: float64(burst), t: now(), now: now}
}

// Take takes one token.
func (b *Bucket) Take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.tokens = min(b.burst, b.tokens+(now-b.t)*b.perS)
	b.t = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Wait is the seconds until a token is there (0 when one is now). It takes none.
func (b *Bucket) Wait() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.perS <= 0 {
		return math.Inf(1)
	}
	return max(0, (1-min(b.burst, b.tokens+(b.now()-b.t)*b.perS))/b.perS)
}

// Dedup is the delivered msg_ids for DedupWindowS, so a replay is dropped, also across a restart (dedup.log).
type Dedup struct {
	path           string
	mu             sync.Mutex
	seen           *OMap[string, float64]
	lines          int
	unsynced       int
	syncedAt       float64
	compactAt      float64
	compactFailing bool
	unlogged       map[string]struct{}
	fh             *os.File
	w              *bufio.Writer
	replaceFn      func(tmp, dst string) error // test seam; nil uses os.Rename / pf.ReplacePrivateState
}

// NewDedup loads dedup.json (older versions) and dedup.log from the state dir, then compacts.
func NewDedup(state string) *Dedup {
	d := &Dedup{
		path:     filepath.Join(state, "dedup.log"),
		seen:     NewOMap[string, float64](),
		syncedAt: mono(),
		unlogged: map[string]struct{}{},
	}
	if b, err := os.ReadFile(filepath.Join(state, "dedup.json")); err == nil {
		if m, ok := pyjson.LoadsObject(b); ok {
			type kv struct {
				k string
				t float64
			}
			var xs []kv
			for k, v := range m {
				if t, ok := pyjson.Number(v); ok {
					xs = append(xs, kv{k, t})
				}
			}
			sort.SliceStable(xs, func(i, j int) bool { return xs[i].t < xs[j].t })
			for _, x := range xs {
				d.seen.Set(x.k, x.t)
			}
		}
	}
	logExisted := false
	if f, err := os.Open(d.path); err == nil {
		logExisted = true
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 65536), 1<<26)
		for sc.Scan() {
			r, ok := pyjson.LoadsObject(sc.Bytes())
			if !ok {
				continue
			}
			m, ok := r["m"].(string)
			if !ok {
				continue
			}
			if del, ok := r["d"]; ok && truthy(del) {
				d.seen.Pop(m)
				continue
			}
			t, ok := pyjson.Number(r["t"])
			if !ok {
				continue
			}
			d.seen.Set(m, t)
			d.seen.MoveToEnd(m)
		}
		f.Close()
	}
	d.expire(nowF())
	if !logExisted && d.seen.Len() == 0 {
		// Fresh empty state dir: open dedup.log directly without a redundant temp-file + fsync + rename.
		fh, err := fsx.OpenPrivate(d.path, true)
		if err != nil {
			panic(err)
		}
		d.fh, d.w = fh, bufio.NewWriter(fh)
		d.lines, d.unsynced, d.syncedAt = 0, 0, mono()
	} else {
		if err := d.compact(false); err != nil {
			panic(err)
		}
		_ = os.Remove(filepath.Join(state, "dedup.json"))
	}
	return d
}

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	if f, ok := pyjson.Number(v); ok {
		return f != 0
	}
	return true
}

func (d *Dedup) expire(now float64) {
	cutoff := now - DedupWindowS
	for {
		k, t, ok := d.seen.Front()
		if !ok || t > cutoff {
			return
		}
		d.seen.PopFront()
		delete(d.unlogged, k)
	}
}

func dedupLine(m string, t float64) string {
	return pyjson.Dumps(pyjson.Obj{{"m", m}, {"t", t}}) + "\n"
}

func (d *Dedup) dropFH() {
	fh, w := d.fh, d.w
	d.fh, d.w = nil, nil
	if w != nil {
		_ = w.Flush()
	}
	if fh != nil {
		_ = fh.Close()
	}
}

func (d *Dedup) reopen() {
	fh, err := fsx.OpenPrivate(d.path, true)
	if err != nil {
		d.fh, d.w = nil, nil
		return
	}
	d.fh, d.w = fh, bufio.NewWriter(fh)
}

func (d *Dedup) replaceBriefly(tmp string) error {
	var err error
	for i := 0; i < DedupReplaceTries; i++ {
		if d.replaceFn != nil {
			err = d.replaceFn(tmp, d.path)
		} else {
			err = os.Rename(tmp, d.path)
		}
		if err == nil {
			return nil
		}
		if i < DedupReplaceTries-1 {
			time.Sleep(time.Duration(10<<i) * time.Millisecond)
		}
	}
	return err
}

func (d *Dedup) compact(soft bool) error {
	tmp := d.path + "." + strconv.Itoa(os.Getpid()) + ".tmp"
	fail := func(err error) error {
		_ = os.Remove(tmp)
		if !soft {
			return err
		}
		d.reopen()
		d.compactAt = mono() + DedupCompactRetryS
		d.compactFailing = true
		return nil
	}
	f, err := fsx.OpenPrivate(tmp, false)
	if err != nil {
		return fail(err)
	}
	w := bufio.NewWriter(f)
	d.seen.Each(func(k string, t float64) { _, _ = w.WriteString(dedupLine(k, t)) })
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fail(err)
	}
	if err := f.Close(); err != nil {
		return fail(err)
	}
	// Close the append handle BEFORE renaming (#2990/#2996/#3188: Windows cannot replace an open file).
	d.dropFH()
	if soft {
		err = d.replaceBriefly(tmp)
	} else if d.replaceFn != nil {
		err = d.replaceFn(tmp, d.path)
	} else {
		err = pf.ReplacePrivateState(tmp, d.path)
	}
	if err != nil {
		return fail(err)
	}
	d.compactFailing = false
	clear(d.unlogged)
	if soft {
		d.reopen()
	} else {
		fh, err := fsx.OpenPrivate(d.path, true)
		if err != nil {
			return err
		}
		d.fh, d.w = fh, bufio.NewWriter(fh)
	}
	d.lines, d.unsynced, d.syncedAt = d.seen.Len(), 0, mono()
	return nil
}

func (d *Dedup) appendLine(mid string, isDel bool, s string) bool {
	if d.compactFailing && !isDel && d.lines > DedupLogGrowthX*(4*d.seen.Len()+1024) {
		d.unlogged[mid] = struct{}{}
		return false
	}
	if d.fh == nil {
		d.reopen()
		if d.fh == nil {
			return false
		}
	}
	if _, err := d.w.WriteString(s); err != nil {
		d.dropFH()
		return false
	}
	d.lines++
	d.unsynced++
	if d.unsynced >= DedupFsyncEvery {
		d.sync()
	}
	return true
}

func (d *Dedup) sync() {
	if d.unsynced > 0 && d.fh != nil {
		if err := d.w.Flush(); err != nil {
			d.dropFH()
		} else if err := d.fh.Sync(); err != nil {
			d.dropFH()
		}
	}
	d.unsynced = 0
	d.syncedAt = mono()
}

// Add is true if mid is new (and is now recorded), false for a duplicate.
// Best effort on disk (#2996/#3188): a compaction or append failure never fails the message.
func (d *Dedup) Add(mid string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := nowF()
	d.expire(now)
	if _, ok := d.seen.Get(mid); ok {
		return false
	}
	d.seen.Set(mid, now)
	d.appendLine(mid, false, dedupLine(mid, now))
	if d.lines > 4*d.seen.Len()+1024 && mono() >= d.compactAt {
		_ = d.compact(true)
	}
	return true
}

// Has: mid is taken (an earlier delivery's, within the window).
func (d *Dedup) Has(mid string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.expire(nowF())
	_, ok := d.seen.Get(mid)
	return ok
}

// Remove: not delivered, so a retry of this msg_id must not count as a duplicate.
func (d *Dedup) Remove(mid string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.seen.Pop(mid); ok {
		if _, wasUnlogged := d.unlogged[mid]; wasUnlogged {
			delete(d.unlogged, mid)
		} else {
			d.appendLine(mid, true, pyjson.Dumps(pyjson.Obj{{"m", mid}, {"d", 1}})+"\n")
		}
	}
}

// Flush writes and fsyncs what isn't on disk yet: the last thing before an orderly exit (no Tick follows).
func (d *Dedup) Flush() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sync()
}

// Tick flushes, and fsyncs every DedupFsyncS.
func (d *Dedup) Tick() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.unsynced > 0 && d.fh != nil {
		if err := d.w.Flush(); err != nil {
			d.dropFH()
			d.unsynced = 0
			return
		}
		if mono()-d.syncedAt >= DedupFsyncS {
			d.sync()
		}
	}
}
