package proxy

import (
	"sort"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const rateWindowSec = 60

type rateBucket struct {
	sec       int64
	msgsIn    int64
	msgsOut   int64
	framesIn  int64
	framesOut int64
}

// trafficMetrics tracks monotonic traffic counters and 60-second sliding-window per-minute rates
// for GET /v1/status (W4 tray data). Zero-value ready and safe for concurrent access.
type trafficMetrics struct {
	mu        sync.Mutex
	msgsIn    int64
	msgsOut   int64
	framesIn  int64
	framesOut int64
	dropped   int64
	refused   int64
	buckets   [rateWindowSec]rateBucket
	nowFn     func() time.Time // nil -> time.Now; tests inject a deterministic clock
}

func (m *trafficMetrics) nowUnix() int64 {
	if m.nowFn != nil {
		return m.nowFn().Unix()
	}
	return time.Now().Unix()
}

func (m *trafficMetrics) bucketLocked(sec int64) *rateBucket {
	idx := int(((sec % rateWindowSec) + rateWindowSec) % rateWindowSec)
	b := &m.buckets[idx]
	if b.sec != sec {
		*b = rateBucket{sec: sec}
	}
	return b
}

// recordEvent updates monotonic counters and the 60s rate ring for proxy traffic events.
func (m *trafficMetrics) recordEvent(kind string) {
	switch kind {
	case "link_rx", "link_tx", "delivered", "sent", "drop", "refused":
	default:
		return
	}
	sec := m.nowUnix()
	m.mu.Lock()
	switch kind {
	case "link_rx":
		m.framesIn++
		m.bucketLocked(sec).framesIn++
	case "link_tx":
		m.framesOut++
		m.bucketLocked(sec).framesOut++
	case "delivered":
		m.msgsIn++
		m.bucketLocked(sec).msgsIn++
	case "sent":
		m.msgsOut++
		m.bucketLocked(sec).msgsOut++
	case "drop":
		m.dropped++
	case "refused":
		m.refused++
	}
	m.mu.Unlock()
}

func (m *trafficMetrics) snapshot() (counters pyjson.Obj, rates pyjson.Obj) {
	sec := m.nowUnix()
	cutoff := sec - rateWindowSec
	m.mu.Lock()
	cMsgsIn := m.msgsIn
	cMsgsOut := m.msgsOut
	cFramesIn := m.framesIn
	cFramesOut := m.framesOut
	cDropped := m.dropped
	cRefused := m.refused
	var rMsgsIn, rMsgsOut, rFramesIn, rFramesOut int64
	for i := range m.buckets {
		b := &m.buckets[i]
		if b.sec > cutoff && b.sec <= sec {
			rMsgsIn += b.msgsIn
			rMsgsOut += b.msgsOut
			rFramesIn += b.framesIn
			rFramesOut += b.framesOut
		}
	}
	m.mu.Unlock()
	counters = pyjson.Obj{
		{K: "msgs_in", V: cMsgsIn},
		{K: "msgs_out", V: cMsgsOut},
		{K: "frames_in", V: cFramesIn},
		{K: "frames_out", V: cFramesOut},
		{K: "dropped", V: cDropped},
		{K: "refused", V: cRefused},
	}
	rates = pyjson.Obj{
		{K: "frames_in_per_min", V: rFramesIn},
		{K: "frames_out_per_min", V: rFramesOut},
		{K: "msgs_in_per_min", V: rMsgsIn},
		{K: "msgs_out_per_min", V: rMsgsOut},
	}
	return counters, rates
}

type linkStatusItem struct {
	name      string
	peer      string
	state     string
	transport string
	via       string
	lastSeen  any
}

// linkStatusSnapshot builds a consistent atomic snapshot of the live-link count and a body-free,
// secret-free, deterministically sorted slice of the proxy's peer link status entries.
func (p *Proxy) linkStatusSnapshot() (int, []any) {
	p.mu.Lock()
	live := 0
	items := make([]linkStatusItem, 0, len(p.links))
	for _, l := range p.links {
		if l == nil {
			continue
		}
		name := p.linkNameLocked(l)
		if name == "" {
			name = l.Peer
		}
		state := "down"
		if l.Alive() {
			state = "up"
			live++
		}
		transport, via := linkTransportAndVia(l)
		var lastSeen any
		if sec := l.lastSeenUnix(); sec > 0 {
			lastSeen = time.Unix(sec, 0).UTC().Format("2006-01-02T15:04:05Z")
		}
		items = append(items, linkStatusItem{
			name:      name,
			peer:      l.Peer,
			state:     state,
			transport: transport,
			via:       via,
			lastSeen:  lastSeen,
		})
	}
	p.mu.Unlock()
	sort.Slice(items, func(i, j int) bool {
		if items[i].name != items[j].name {
			return items[i].name < items[j].name
		}
		return items[i].peer < items[j].peer
	})
	out := make([]any, len(items))
	for i, it := range items {
		out[i] = pyjson.Obj{
			{K: "name", V: it.name},
			{K: "peer", V: it.peer},
			{K: "state", V: it.state},
			{K: "transport", V: it.transport},
			{K: "via", V: it.via},
			{K: "last_seen", V: it.lastSeen},
		}
	}
	return live, out
}

func (p *Proxy) linkNameLocked(l *Link) string {
	bestRoute := ""
	for _, rt := range p.routes {
		if (rt.Link == l || rt.Origin == l.Peer) && rt.Name != "" {
			if bestRoute == "" || rt.Name < bestRoute {
				bestRoute = rt.Name
			}
		}
	}
	if bestRoute != "" {
		return bestRoute
	}
	if l.Entry != nil && l.Entry.Name != "" {
		return l.Entry.Name
	}
	if l.MeshLink != nil && l.MeshLink.Name != "" {
		return l.MeshLink.Name
	}
	bestCell := ""
	for name, c := range p.cells {
		if c != nil && c.iid == l.Peer && name != "" {
			if bestCell == "" || name < bestCell {
				bestCell = name
			}
		}
	}
	return bestCell
}

func linkTransportAndVia(l *Link) (transport, via string) {
	if !l.Mesh {
		return "local", "local"
	}
	if l.MeshLink != nil {
		if l.MeshLink.Path == "relay" || l.Kind == "relay" || l.MeshLink.Kind == "relay" {
			return "relay", "relay"
		}
		switch l.MeshLink.Path {
		case "lan":
			return "tls", "lan"
		case "direct":
			return "tls", "direct"
		}
		if l.MeshLink.Via {
			return "tls", "via"
		}
	}
	if l.Kind == "relay" {
		return "relay", "relay"
	}
	return "tls", "direct"
}
