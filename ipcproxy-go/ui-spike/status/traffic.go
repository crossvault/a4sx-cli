package status

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	pairWindowSeconds = 60
	maxPairEntries    = 512
)

type pairKey struct {
	meshID string
	from   string
	to     string
}

type pairBuckets struct {
	counts map[int64]int
	last   int64
}

// PairRate is the message volume observed in one direction over the last 60 seconds.
type PairRate struct {
	MeshID string `json:"mesh_id,omitempty"`
	From   string `json:"from"`
	To     string `json:"to"`
	Sent   int    `json:"sent"`
}

type linkCounterSnap struct {
	msgsIn    int64
	msgsOut   int64
	framesIn  int64
	framesOut int64
}

// Feed gathers live per-cell traffic and link state: preferring each proxy's loopback GET /v1/status
// (W4 counters, rates, and link_list) and falling back cleanly to tailing <state>/a4sx/agents/<cell>/state/proxy.log
// only for cells where /v1/status is unreachable or does not return W4 counters/links yet.
type Feed struct {
	a4sxDir          string
	client           *http.Client
	pairNowFn        func() time.Time
	mu               sync.Mutex
	pos              map[string]int64
	minutes          map[int64][2]int
	links            map[[2]string]Link
	seen             map[[2]string]float64
	recent           []Event
	hourly           map[string]*CellHour
	proxies          map[string]ProxyStatus
	prevCounters     map[string]ProxyCounters
	prevLinkCounters map[[2]string]linkCounterSnap
	pairs            map[pairKey]*pairBuckets
	w4Seeded         map[string]bool
	prevLinks        map[[2]string]bool
	lastActive       map[string]float64
	paused           atomic.Bool
	interval         atomic.Int64 // nanoseconds; <= 0 means time.Second
	rev              atomic.Uint64
	wake             chan struct{}
	stop             chan struct{}
	stopOnce         sync.Once
}

// Event is one proxy event (from /v1/status deltas or proxy.log fallback) that the traffic view renders.
type Event struct {
	T         float64 `json:"t"`
	Cell      string  `json:"cell"`
	Kind      string  `json:"kind"` // in out delivered sent drop up down refused
	Peer      string  `json:"peer"`
	Op        string  `json:"op"`
	Transport string  `json:"transport"`
	Why       string  `json:"why"`
}

// Link is a peer link a cell's log saw open (or close).
type Link struct {
	Up        bool    `json:"up"`
	Transport string  `json:"transport"`
	T         float64 `json:"t"`
}

// CellHour is one cell's counts in the last hour and its proxy's last start.
type CellHour struct {
	In, Out, Delivered, Sent, Dropped int
	Start, Last                       float64
}

var kinds = map[string]string{"link_rx": "in", "link_tx": "out", "delivered": "delivered", "sent": "sent",
	"drop": "drop", "mesh_link_up": "up", "mesh_link_down": "down", "mesh_link_refused": "refused"}

const backfill = 1 << 20

// NewFeed starts polling local /v1/status endpoints (and proxy.log fallback) once a second.
func NewFeed() *Feed {
	return NewFeedWithDir(A4SX())
}

// NewFeedWithDir starts a background Feed rooted at a4sxDir.
func NewFeedWithDir(a4sxDir string) *Feed {
	f := NewFeedPaused(a4sxDir, defaultLoopbackClient)
	go func() {
		for {
			if !f.paused.Load() {
				f.PollOnce()
			}
			timer := time.NewTimer(f.Interval())
			select {
			case <-f.stop:
				timer.Stop()
				return
			case <-f.wake:
				timer.Stop()
			case <-timer.C:
			}
		}
	}()
	return f
}

// SetPaused pauses or resumes background polling without stopping the Feed goroutine.
// Safe default is unpaused (unchanged active behavior). Resuming wakes the loop immediately.
func (f *Feed) SetPaused(paused bool) {
	if f == nil {
		return
	}
	if f.paused.Swap(paused) != paused && !paused {
		f.signalWake()
	}
}

// Paused reports whether background polling is currently paused.
func (f *Feed) Paused() bool {
	if f == nil {
		return false
	}
	return f.paused.Load()
}

// SetInterval changes the background poll cadence (e.g. a slower interval while hidden in the tray).
// Values <= 0 reset to the default 1s interval. Changing the interval wakes the loop immediately.
func (f *Feed) SetInterval(d time.Duration) {
	if f == nil {
		return
	}
	if d <= 0 {
		d = time.Second
	}
	if time.Duration(f.interval.Swap(int64(d))) != d {
		f.signalWake()
	}
}

// Interval returns the current background poll cadence (default 1s).
func (f *Feed) Interval() time.Duration {
	if f == nil {
		return time.Second
	}
	if d := time.Duration(f.interval.Load()); d > 0 {
		return d
	}
	return time.Second
}

func (f *Feed) signalWake() {
	if f.wake == nil {
		return
	}
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// IsSignalOp reports whether a frame op is a connection signal (announce, withdraw, rcpt, ping, pong)
// rather than a real message ("msg").
func IsSignalOp(op string) bool {
	switch op {
	case "announce", "withdraw", "rcpt", "ping", "pong":
		return true
	default:
		return false
	}
}

// IsSignalEvent reports whether e is a connection-signal frame (announce, withdraw, rcpt, ping, pong).
func IsSignalEvent(e Event) bool {
	return (e.Kind == "in" || e.Kind == "out") && IsSignalOp(e.Op)
}

// IsFlightEvent reports whether e represents a real message ("msg") with a known peer target
// that should animate as a flying dot in the traffic view.
// Connection signals (announce, withdraw, rcpt, ping, pong), generic frames, and events
// without a known Peer never fly.
func IsFlightEvent(e Event) bool {
	if e.Peer == "" {
		return false
	}
	switch e.Kind {
	case "sent", "delivered":
		return true
	case "in", "out":
		return e.Op == "msg"
	default:
		return false
	}
}

// FilterLiveEvents returns the events shown in the LIVE list. When showSignals is false,
// connection signals (announce, withdraw, rcpt, ping, pong) and non-message frame ticks
// (in/out events with Op != "msg", including Op == "") are excluded so real messages stand out.
func FilterLiveEvents(events []Event, showSignals bool) []Event {
	if showSignals {
		return events
	}
	out := make([]Event, 0, len(events))
	for _, e := range events {
		if IsSignalEvent(e) || ((e.Kind == "in" || e.Kind == "out") && e.Op != "msg") {
			continue
		}
		out = append(out, e)
	}
	return out
}

const maxFlightsPerLinkPoll = 20

func optInt64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// NewFeedPaused creates a Feed that does not spawn a background goroutine; callers drive it via PollOnce() (tests).
func NewFeedPaused(a4sxDir string, client *http.Client) *Feed {
	if client == nil {
		client = defaultLoopbackClient
	}
	return &Feed{
		a4sxDir:          a4sxDir,
		client:           client,
		pairNowFn:        time.Now,
		pos:              map[string]int64{},
		minutes:          map[int64][2]int{},
		links:            map[[2]string]Link{},
		seen:             map[[2]string]float64{},
		hourly:           map[string]*CellHour{},
		proxies:          map[string]ProxyStatus{},
		prevCounters:     map[string]ProxyCounters{},
		prevLinkCounters: map[[2]string]linkCounterSnap{},
		pairs:            map[pairKey]*pairBuckets{},
		w4Seeded:         map[string]bool{},
		prevLinks:        map[[2]string]bool{},
		lastActive:       map[string]float64{},
		wake:             make(chan struct{}, 1),
		stop:             make(chan struct{}),
	}
}

func (f *Feed) Stop() { f.stopOnce.Do(func() { close(f.stop) }) }

// PollOnce runs one poll cycle: queries /v1/status for all attached cells, then tails proxy.log only for
// cells that do not provide complete W4 counters+links from /v1/status.
func (f *Feed) PollOnce() {
	proxies := PollProxyStatusesWithClient(f.a4sxDir, f.client)
	skipLog := f.ingestProxies(proxies)
	f.pollLogs(skipLog)
	f.rev.Add(1)
}

// Revision increments once after each completed PollOnce cycle so callers can skip redundant work.
func (f *Feed) Revision() uint64 {
	if f == nil {
		return 0
	}
	return f.rev.Load()
}

func counterDelta(cur, prev int64) int64 {
	if cur >= prev {
		return cur - prev
	}
	return cur // proxy restarted and counters reset
}

func linkRowTransport(l ProxyLink) string {
	if l.Transport == "relay" || l.Via == "relay" {
		return "relay"
	}
	if l.Via != "" {
		return l.Via
	}
	return l.Transport
}

func parseRFC3339Unix(s string) float64 {
	if s == "" {
		return 0
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return float64(t.UnixNano()) / 1e9
	}
	return 0
}

func (f *Feed) pairNow() time.Time {
	if f.pairNowFn != nil {
		return f.pairNowFn()
	}
	return time.Now()
}

func (f *Feed) prunePairsLocked(cutoff int64) {
	for k, pb := range f.pairs {
		total := 0
		for s, c := range pb.counts {
			if s < cutoff || c <= 0 {
				delete(pb.counts, s)
				continue
			}
			total += c
		}
		if total <= 0 {
			delete(f.pairs, k)
		}
	}
}

func (f *Feed) recordPairLocked(meshID, from, to string, delta int, sec int64) {
	if delta <= 0 || from == "" || to == "" {
		return
	}
	if f.pairs == nil {
		f.pairs = map[pairKey]*pairBuckets{}
	}
	cutoff := sec - pairWindowSeconds + 1
	k := pairKey{meshID: meshID, from: from, to: to}
	pb := f.pairs[k]
	if pb == nil {
		if len(f.pairs) >= maxPairEntries {
			f.prunePairsLocked(cutoff)
		}
		if len(f.pairs) >= maxPairEntries {
			var oldestKey pairKey
			var oldestLast int64
			first := true
			for ek, epb := range f.pairs {
				if first || epb.last < oldestLast || (epb.last == oldestLast && (ek.meshID < oldestKey.meshID || (ek.meshID == oldestKey.meshID && (ek.from < oldestKey.from || (ek.from == oldestKey.from && ek.to < oldestKey.to))))) {
					oldestKey = ek
					oldestLast = epb.last
					first = false
				}
			}
			if !first {
				delete(f.pairs, oldestKey)
			}
		}
		pb = &pairBuckets{counts: map[int64]int{}}
		f.pairs[k] = pb
	}
	for s, c := range pb.counts {
		if s < cutoff || c <= 0 {
			delete(pb.counts, s)
		}
	}
	pb.counts[sec] += delta
	if sec > pb.last {
		pb.last = sec
	}
}

func (f *Feed) ingestProxies(proxies map[string]ProxyStatus) map[string]bool {
	nowTime := f.pairNow()
	now := float64(nowTime.UnixNano()) / 1e9
	pairSec := nowTime.Unix()
	curMin := int64(now) / 60
	skipLog := map[string]bool{}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.proxies = proxies

	type meshCellKey struct {
		meshID string
		cell   string
	}
	localReportingIDs := map[string]bool{}
	localReportingCells := map[meshCellKey]bool{}
	for cell, ps := range proxies {
		if !ps.HasW4Metrics() || !ps.HasW4Links() {
			continue
		}
		reportsLinkCounters := false
		for _, l := range ps.Links {
			if l.HasTrafficCounters() {
				reportsLinkCounters = true
				break
			}
		}
		if !reportsLinkCounters {
			continue
		}
		meshID := strings.TrimSpace(ps.MeshID)
		localReportingCells[meshCellKey{meshID: meshID, cell: cell}] = true
		if ps.Cell != "" && ps.Cell != cell {
			localReportingCells[meshCellKey{meshID: meshID, cell: ps.Cell}] = true
		}
		if ps.InstanceID != "" {
			localReportingIDs[ps.InstanceID] = true
		}
	}

	for cell, ps := range proxies {
		cellMesh := strings.TrimSpace(ps.MeshID)
		if ps.HasW4Metrics() && ps.HasW4Links() {
			skipLog[cell] = true
		}
		hasPerLinkCounters := false
		if ps.HasW4Links() {
			for _, l := range ps.Links {
				if l.HasTrafficCounters() {
					hasPerLinkCounters = true
					break
				}
			}
		}
		if ps.HasW4Metrics() {
			var dIn, dOut, dMsgsIn, dMsgsOut, dDrop int64
			if ps.Counters != nil {
				if prev, ok := f.prevCounters[cell]; ok {
					dIn = counterDelta(ps.Counters.FramesIn, prev.FramesIn)
					dOut = counterDelta(ps.Counters.FramesOut, prev.FramesOut)
					dMsgsIn = counterDelta(ps.Counters.MsgsIn, prev.MsgsIn)
					dMsgsOut = counterDelta(ps.Counters.MsgsOut, prev.MsgsOut)
					dDrop = counterDelta(ps.Counters.Dropped, prev.Dropped)
					if dMsgsIn > 0 || dMsgsOut > 0 {
						m := f.minutes[curMin]
						m[0] += int(dMsgsIn)
						m[1] += int(dMsgsOut)
						f.minutes[curMin] = m
					}
				} else if ps.Rates != nil && !f.w4Seeded[cell] {
					if ps.Rates.MsgsInPerMin > 0 || ps.Rates.MsgsOutPerMin > 0 {
						m := f.minutes[curMin]
						m[0] += int(ps.Rates.MsgsInPerMin)
						m[1] += int(ps.Rates.MsgsOutPerMin)
						f.minutes[curMin] = m
					}
					f.w4Seeded[cell] = true
				}
				f.prevCounters[cell] = *ps.Counters
			} else if ps.Rates != nil && !f.w4Seeded[cell] {
				if ps.Rates.MsgsInPerMin > 0 || ps.Rates.MsgsOutPerMin > 0 {
					m := f.minutes[curMin]
					m[0] += int(ps.Rates.MsgsInPerMin)
					m[1] += int(ps.Rates.MsgsOutPerMin)
					f.minutes[curMin] = m
				}
				f.w4Seeded[cell] = true
			}
			if dIn > 0 || dOut > 0 || dMsgsIn > 0 || dMsgsOut > 0 || dDrop > 0 {
				f.lastActive[cell] = now
				if skipLog[cell] {
					if !hasPerLinkCounters {
						// Legacy /v1/status without per-link breakdown: never guess the first link.
						// Leave Peer empty so the UI draws only a pulse at the cell.
						if dIn > 0 {
							f.recent = append(f.recent, Event{T: now, Cell: cell, Kind: "in"})
						}
						if dOut > 0 {
							f.recent = append(f.recent, Event{T: now, Cell: cell, Kind: "out"})
						}
						if dMsgsIn > 0 {
							f.recent = append(f.recent, Event{T: now, Cell: cell, Kind: "delivered"})
						}
						if dMsgsOut > 0 {
							f.recent = append(f.recent, Event{T: now, Cell: cell, Kind: "sent"})
						}
					}
					if dDrop > 0 {
						f.recent = append(f.recent, Event{T: now, Cell: cell, Kind: "drop", Why: "proxy"})
					}
				}
			}
		}
		if ps.HasW4Links() {
			for _, l := range ps.Links {
				peer := l.Name
				if peer == "" {
					peer = l.Peer
				}
				if peer == "" {
					continue
				}
				peerKey := l.Peer
				if peerKey == "" {
					peerKey = peer
				}
				key := [2]string{cell, peer}
				up := l.State == "up"
				if prevUp, seen := f.prevLinks[key]; seen && prevUp != up && skipLog[cell] {
					kind := "down"
					if up {
						kind = "up"
					}
					f.recent = append(f.recent, Event{T: now, Cell: cell, Kind: kind, Peer: clip(peer, 64),
						Transport: clip(linkRowTransport(l), 16)})
				}
				f.prevLinks[key] = up
				if ts := parseRFC3339Unix(l.LastSeen); ts > f.seen[key] {
					f.seen[key] = ts
				}
				if l.HasTrafficCounters() && skipLog[cell] {
					ckey := [2]string{cell, peerKey}
					cur := linkCounterSnap{
						msgsIn:    optInt64(l.MsgsIn),
						msgsOut:   optInt64(l.MsgsOut),
						framesIn:  optInt64(l.FramesIn),
						framesOut: optInt64(l.FramesOut),
					}
					if prev, ok := f.prevLinkCounters[ckey]; ok {
						ldIn := counterDelta(cur.framesIn, prev.framesIn)
						ldOut := counterDelta(cur.framesOut, prev.framesOut)
						ldMsgsIn := counterDelta(cur.msgsIn, prev.msgsIn)
						ldMsgsOut := counterDelta(cur.msgsOut, prev.msgsOut)
						if ldIn > 0 || ldOut > 0 || ldMsgsIn > 0 || ldMsgsOut > 0 {
							f.lastActive[cell] = now
						}
						clippedPeer := clip(peer, 64)
						if ldIn > 0 {
							f.recent = append(f.recent, Event{T: now, Cell: cell, Kind: "in", Peer: clippedPeer})
						}
						if ldOut > 0 {
							f.recent = append(f.recent, Event{T: now, Cell: cell, Kind: "out", Peer: clippedPeer})
						}
						for i := int64(0); i < ldMsgsIn && i < maxFlightsPerLinkPoll; i++ {
							f.recent = append(f.recent, Event{T: now, Cell: cell, Kind: "delivered", Peer: clippedPeer})
						}
						for i := int64(0); i < ldMsgsOut && i < maxFlightsPerLinkPoll; i++ {
							f.recent = append(f.recent, Event{T: now, Cell: cell, Kind: "sent", Peer: clippedPeer})
						}
						if cur.msgsOut > prev.msgsOut {
							f.recordPairLocked(cellMesh, cell, clippedPeer, int(cur.msgsOut-prev.msgsOut), pairSec)
						}
						if cur.msgsIn > prev.msgsIn {
							senderReportsLocally := (l.Peer != "" && localReportingIDs[l.Peer]) ||
								localReportingCells[meshCellKey{meshID: cellMesh, cell: peer}] ||
								localReportingCells[meshCellKey{meshID: cellMesh, cell: clippedPeer}]
							if !senderReportsLocally {
								f.recordPairLocked(cellMesh, clippedPeer, cell, int(cur.msgsIn-prev.msgsIn), pairSec)
							}
						}
					}
					f.prevLinkCounters[ckey] = cur
				}
			}
		}
	}

	if len(f.recent) > 2000 {
		f.recent = f.recent[len(f.recent)-2000:]
	}
	cutoff := curMin - 61
	for k := range f.minutes {
		if k < cutoff {
			delete(f.minutes, k)
		}
	}
	return skipLog
}

func (f *Feed) pollLogs(skipLog map[string]bool) {
	root := filepath.Join(f.a4sxDir, "agents")
	ents, err := os.ReadDir(root)
	if err != nil {
		return
	}
	for _, e := range ents {
		if skipLog[e.Name()] {
			continue
		}
		path := filepath.Join(root, e.Name(), "state", "proxy.log")
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		size := st.Size()
		f.mu.Lock()
		start, known := f.pos[path]
		f.mu.Unlock()
		if !known {
			start = max(0, size-backfill)
		}
		if size < start {
			start = 0 // rotated or cut
		}
		if size == start {
			continue
		}
		data := readRange(path, start, size)
		if !known && start > 0 {
			if i := bytes.IndexByte(data, '\n'); i >= 0 {
				data = data[i+1:]
			} else {
				data = nil
			}
		}
		cut := bytes.LastIndexByte(data, '\n') + 1
		f.mu.Lock()
		f.pos[path] = size - int64(len(data)-cut)
		f.mu.Unlock()
		f.take(e.Name(), data[:cut])
	}
}

func readRange(path string, from, to int64) []byte {
	fh, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer fh.Close()
	if _, err := fh.Seek(from, io.SeekStart); err != nil {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(fh, to-from))
	return b
}

func (f *Feed) take(cell string, data []byte) {
	now := float64(time.Now().UnixNano()) / 1e9
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.hourly[cell]
	if h == nil {
		h = &CellHour{}
		f.hourly[cell] = h
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e map[string]any
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		t, ok := e["t"].(float64)
		if !ok {
			continue
		}
		ev, _ := e["ev"].(string)
		if ev == "start" {
			h.Start = t
		}
		h.Last = t
		kind, ok := kinds[ev]
		if !ok {
			continue
		}
		peer := str(e["peer"], str(e["to"], str(e["via"], "")))
		if kind == "delivered" {
			peer = strings.SplitN(str(e["from_name"], ""), " (", 2)[0]
		}
		x := Event{T: t, Cell: cell, Kind: kind, Peer: clip(peer, 64), Op: clip(str(e["op"], ""), 24),
			Transport: clip(str(e["transport"], ""), 16), Why: clip(str(e["reason"], ""), 60)}
		switch kind {
		case "in", "out":
			// Only real messages ("msg") count toward the 60-minute message bars.
			// Connection signals (announce, withdraw, rcpt, ping, pong) still mark peers as seen.
			if x.Op == "msg" {
				m := f.minutes[int64(t)/60]
				if kind == "in" {
					m[0]++
				} else {
					m[1]++
				}
				f.minutes[int64(t)/60] = m
			}
			if peer != "" && t > f.seen[[2]string{cell, peer}] {
				f.seen[[2]string{cell, peer}] = t
			}
		case "up", "down", "refused":
			if peer != "" {
				f.links[[2]string{cell, peer}] = Link{Up: kind == "up", Transport: x.Transport, T: t}
			}
		}
		f.recent = append(f.recent, x)
	}
	sort.SliceStable(f.recent, func(i, j int) bool { return f.recent[i].T < f.recent[j].T })
	if len(f.recent) > 2000 {
		f.recent = f.recent[len(f.recent)-2000:]
	}
	cutoff := int64(now)/60 - 61
	for k := range f.minutes {
		if k < cutoff {
			delete(f.minutes, k)
		}
	}
}

func str(v any, def string) string {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return def
}

func clip(s string, n int) string {
	s = plainChars(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Live is what the window polls once a second.
type Live struct {
	Source        string                    `json:"source,omitempty"` // "v1/status" | "hybrid" | "proxy.log" | "none"
	Series        [][2]int                  `json:"series"`           // last 60 minutes, oldest first: [msgs_in, msgs_out]
	RateIn        int                       `json:"rate_in"`
	RateOut       int                       `json:"rate_out"`
	MsgRateIn     int                       `json:"msg_rate_in"`
	MsgRateOut    int                       `json:"msg_rate_out"`
	SignalsHour   int                       `json:"signals_hour"` // announce/withdraw/rcpt/ping/pong frames in last hour (for Diagnose)
	SignalsMin    int                       `json:"signals_min"`  // announce/withdraw/rcpt/ping/pong frames in last minute (for Diagnose)
	Hour          map[string]int            `json:"hour"`
	Links         []LinkRow                 `json:"links"`
	Seen          []LinkRow                 `json:"seen"`
	Recent        []Event                   `json:"recent"`
	PerCell       map[string]map[string]int `json:"per_cell"`                  // cell -> in/out in the last minute
	CellHour      map[string]map[string]any `json:"cell_hour"`                 // cell -> counts (W4 /v1/status or last hour proxy.log)
	Proxies       map[string]ProxyStatus    `json:"proxies,omitempty"`         // latest per-cell GET /v1/status
	Pairs         []PairRate                `json:"pairs,omitempty"`           // directional msg counts over last 60s
	HasPendingNav bool                      `json:"has_pending_nav,omitempty"` // true when tray queued a deep-link navigation target
}

// LinkRow is a link or a recent exchange, flattened for JSON.
type LinkRow struct {
	Cell      string `json:"cell"`
	Peer      string `json:"peer"`
	Transport string `json:"transport"`
}

// View is a consistent copy for the window.
func (f *Feed) View() Live {
	nowTime := f.pairNow()
	now := float64(nowTime.UnixNano()) / 1e9
	pairCutoff := nowTime.Unix() - pairWindowSeconds + 1
	f.mu.Lock()
	defer f.mu.Unlock()
	cur := int64(now) / 60
	l := Live{
		Hour:     map[string]int{},
		PerCell:  map[string]map[string]int{},
		CellHour: map[string]map[string]any{},
		Proxies:  map[string]ProxyStatus{},
	}
	for m := cur - 59; m <= cur; m++ {
		l.Series = append(l.Series, f.minutes[m])
	}

	w4Metrics := map[string]bool{}
	w4Links := map[string]bool{}
	w4Used := false
	logUsed := false

	for cell, ps := range f.proxies {
		l.Proxies[cell] = ps
		if ps.HasW4Metrics() {
			w4Metrics[cell] = true
			w4Used = true
			if ps.Rates != nil {
				rIn := int(ps.Rates.FramesInPerMin)
				rOut := int(ps.Rates.FramesOutPerMin)
				mIn := int(ps.Rates.MsgsInPerMin)
				mOut := int(ps.Rates.MsgsOutPerMin)
				l.RateIn += rIn
				l.RateOut += rOut
				l.MsgRateIn += mIn
				l.MsgRateOut += mOut
				l.SignalsMin += max(0, rIn-mIn) + max(0, rOut-mOut)
				hot := now-f.lastActive[cell] < 5
				if rIn > 0 || rOut > 0 || mIn > 0 || mOut > 0 || hot {
					pc := map[string]int{
						"in":       rIn,
						"out":      rOut,
						"msgs_in":  mIn,
						"msgs_out": mOut,
					}
					if hot {
						pc["hot"] = 1
					}
					l.PerCell[cell] = pc
				}
			}
			if ps.Counters != nil {
				c := ps.Counters
				l.Hour["in"] += int(c.FramesIn)
				l.Hour["out"] += int(c.FramesOut)
				l.Hour["delivered"] += int(c.MsgsIn)
				l.Hour["sent"] += int(c.MsgsOut)
				l.Hour["drop"] += int(c.Dropped)
				l.SignalsHour += max(0, int(c.FramesIn-c.MsgsIn)) + max(0, int(c.FramesOut-c.MsgsOut))
				l.CellHour[cell] = map[string]any{
					"in":        int(c.FramesIn),
					"out":       int(c.FramesOut),
					"delivered": int(c.MsgsIn),
					"sent":      int(c.MsgsOut),
					"dropped":   int(c.Dropped),
					"start":     parseRFC3339Unix(ps.StartedAt),
					"source":    "v1/status",
				}
			}
		}
		if ps.HasW4Links() {
			w4Links[cell] = true
			w4Used = true
			for _, lk := range ps.Links {
				if lk.State != "up" {
					continue
				}
				peer := lk.Name
				if peer == "" {
					peer = lk.Peer
				}
				l.Links = append(l.Links, LinkRow{Cell: cell, Peer: peer, Transport: linkRowTransport(lk)})
			}
		}
	}

	// Fallback to proxy.log metrics only for cells that lack W4 counters/rates.
	hourly := map[string]*CellHour{}
	for _, e := range f.recent {
		if w4Metrics[e.Cell] {
			continue
		}
		if e.T >= now-3600 {
			logUsed = true
			if IsSignalEvent(e) {
				l.SignalsHour++
			} else {
				l.Hour[e.Kind]++
			}
			h := hourly[e.Cell]
			if h == nil {
				h = &CellHour{}
				hourly[e.Cell] = h
			}
			switch e.Kind {
			case "in":
				if !IsSignalEvent(e) {
					h.In++
				}
			case "out":
				if !IsSignalEvent(e) {
					h.Out++
				}
			case "delivered":
				h.Delivered++
			case "sent":
				h.Sent++
			case "drop":
				h.Dropped++
			}
		}
		if e.T >= now-60 && (e.Kind == "in" || e.Kind == "out") {
			logUsed = true
			if IsSignalEvent(e) {
				l.SignalsMin++
			} else if e.Op == "msg" {
				if e.Kind == "in" {
					l.RateIn++
					l.MsgRateIn++
				} else {
					l.RateOut++
					l.MsgRateOut++
				}
				pc := l.PerCell[e.Cell]
				if pc == nil {
					pc = map[string]int{}
					l.PerCell[e.Cell] = pc
				}
				pc[e.Kind]++
				if now-e.T < 5 {
					pc["hot"] = 1
				}
			}
		}
	}
	for cell, h := range hourly {
		s := f.hourly[cell]
		start := 0.0
		if s != nil {
			start = s.Start
		}
		l.CellHour[cell] = map[string]any{
			"in": h.In, "out": h.Out, "delivered": h.Delivered, "sent": h.Sent,
			"dropped": h.Dropped, "start": start, "source": "proxy.log",
		}
	}

	// Fallback to proxy.log links only for cells that lack W4 link_list.
	for k, v := range f.links {
		if w4Links[k[0]] {
			continue
		}
		if v.Up {
			logUsed = true
			l.Links = append(l.Links, LinkRow{Cell: k[0], Peer: k[1], Transport: v.Transport})
		}
	}
	for k, t := range f.seen {
		if t >= now-600 {
			l.Seen = append(l.Seen, LinkRow{Cell: k[0], Peer: k[1]})
		}
	}
	sort.Slice(l.Links, func(i, j int) bool {
		if l.Links[i].Cell != l.Links[j].Cell {
			return l.Links[i].Cell < l.Links[j].Cell
		}
		return l.Links[i].Peer < l.Links[j].Peer
	})
	sort.Slice(l.Seen, func(i, j int) bool {
		if l.Seen[i].Cell != l.Seen[j].Cell {
			return l.Seen[i].Cell < l.Seen[j].Cell
		}
		return l.Seen[i].Peer < l.Seen[j].Peer
	})
	switch {
	case w4Used && logUsed:
		l.Source = "hybrid"
	case w4Used:
		l.Source = "v1/status"
	case logUsed || len(f.hourly) > 0:
		l.Source = "proxy.log"
	default:
		l.Source = "none"
	}
	for k, pb := range f.pairs {
		total := 0
		for s, c := range pb.counts {
			if s < pairCutoff || c <= 0 {
				delete(pb.counts, s)
				continue
			}
			total += c
		}
		if total <= 0 {
			delete(f.pairs, k)
			continue
		}
		l.Pairs = append(l.Pairs, PairRate{MeshID: k.meshID, From: k.from, To: k.to, Sent: total})
	}
	sort.Slice(l.Pairs, func(i, j int) bool {
		if l.Pairs[i].Sent != l.Pairs[j].Sent {
			return l.Pairs[i].Sent > l.Pairs[j].Sent
		}
		if l.Pairs[i].MeshID != l.Pairs[j].MeshID {
			return l.Pairs[i].MeshID < l.Pairs[j].MeshID
		}
		if l.Pairs[i].From != l.Pairs[j].From {
			return l.Pairs[i].From < l.Pairs[j].From
		}
		return l.Pairs[i].To < l.Pairs[j].To
	})
	n := len(f.recent)
	l.Recent = append([]Event(nil), f.recent[max(0, n-40):]...)
	return l
}
