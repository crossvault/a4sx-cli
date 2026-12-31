package proxy

// Conformance tests for the mirrored public proxy message envelope vectors
// (`tests/vectors/peer-envelope.json`, crossvault/a4sx-protocol §8.2a / §8.4).
//
// Cases implemented in Go today run directly against `Proxy.onFrame` and `mesh.ReadFrame`.
// Cases whose Go implementation is still tracked for a later CLI release (ENV-1, ENV-2, ENV-3)
// are listed explicitly as skipped subtests with their exact tracking reason so coverage is never overstated.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

type publicEnvContext struct {
	LinkSub    string            `json:"link_sub"`
	LinkAid    string            `json:"link_aid"`
	LinkName   string            `json:"link_name"`
	Routes     map[string]string `json:"routes"`
	OwnAid     string            `json:"own_aid"`
	Now        int64             `json:"now"`
	OwnLimitMs int64             `json:"own_limit_ms"`
	Caps       []string          `json:"caps"`
}

type publicEnvDoc struct {
	V       int              `json:"v"`
	What    string           `json:"what"`
	Context publicEnvContext `json:"context"`
	ENV1    struct {
		What     string          `json:"what"`
		Frame    json.RawMessage `json:"frame"`
		FrameHex string          `json:"frame_hex"`
	} `json:"ENV-1"`
	ENV2 struct {
		What string `json:"what"`
	} `json:"ENV-2"`
	ENV3 struct {
		What string `json:"what"`
	} `json:"ENV-3"`
	ENV4 struct {
		What         string          `json:"what"`
		Frame        json.RawMessage `json:"frame"`
		Announcement map[string]any  `json:"announcement"`
	} `json:"ENV-4"`
	Negatives []struct {
		ID       string          `json:"id"`
		What     string          `json:"what"`
		M        json.RawMessage `json:"m"`
		Expected string          `json:"expected"`
	} `json:"negatives"`
}

func newPublicVectorProxy(t *testing.T, ctx publicEnvContext, withRoute bool, linkName string) (*Proxy, *Link) {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	cfg := filepath.Join(dir, "cfg")
	sessions := filepath.Join(cfg, "sessions")
	for _, d := range []string{state, sessions} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p := &Proxy{
		conf:       map[string]any{},
		links:      map[string]*Link{},
		dialing:    map[string]bool{},
		routes:     map[string]*Route{},
		byName:     map[string]string{},
		seenAnn:    NewOMap[string, bool](),
		outbox:     NewOMap[string, outboxEnt](),
		mirrors:    map[string]*Mirror{},
		windows:    map[winKey]*window{},
		flowsPolld: -1e18,
		wildNotice: map[wildKey]bool{},
		recCache:   map[string]recCached{},
		mirrorFail: map[string][2]float64{},
		syncWanted: make(chan struct{}, 1),
		meshNotice: map[string]float64{},
		meshAids:   map[string]bool{},
		meshLinks:  map[*mesh.MeshLink]*Link{},
		cells:      map[string]*cellMem{},
		queues:     map[string][]*queueItem{},
		draining:   map[string]bool{},
		drainPace:  map[string]*Bucket{},
		drainWaits: map[string]*drainSlot{},
		sentCopy:   NewOMap[string, *sentCopyEnt](),
		dstate:     NewOMap[string, *dstate](),
		unconfGone: NewOMap[string, float64](),
		nativeIn:   NewOMap[string, *rcptEnt](),
		mdeliv:     map[int64]*mdeliv{},
		rcptKept:   map[string]bool{},
		nativeOut:  NewOMap[string, string](),
		senderPend: NewOMap[string, senderPending](),
		swept:      NewOMap[string, sweptEnt](),
		seqHi:      -1,
		Agent:      "review-bot",
		Aid:        ctx.OwnAid,
		ID:         "p-review-bot",
		State:      state,
		cfg:        cfg,
		sessions:   sessions,
	}
	t.Cleanup(func() {
		p.logMu.Lock()
		if p.logFh != nil {
			_ = p.logFh.Close()
			p.logFh = nil
		}
		p.logMu.Unlock()
	})
	p.rate = RateConf(nil)
	p.inbound = NewBucket(p.rate["total_burst"], p.rate["total_per_min"])
	p.dedup = NewDedup(p.State)
	p.mesh = &mesh.Mode{
		MeshID: "msh_c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3",
		Ident:  &mesh.Identity{Aid: ctx.OwnAid},
		IID:    "ins_b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
	}
	p.flows = NewFlowSource(p, "", []any{
		map[string]any{"from_aid": ctx.LinkAid, "to_aid": ctx.OwnAid, "direction": "both"},
	})

	l := newLink(p, ctx.LinkSub, nil, &RegEntry{Aid: ctx.LinkAid, Name: linkName})
	l.Mesh = true
	if withRoute {
		caps := map[string]bool{}
		for _, c := range ctx.Caps {
			caps[c] = true
		}
		for aid, name := range ctx.Routes {
			p.byName[name] = aid
			p.routes[aid] = &Route{
				Name:   name,
				Origin: ctx.LinkSub,
				Slots:  map[string]Slot{"s1": {Launch: "aa495f9ea0bf0a0a"}},
				Link:   l,
				Caps:   caps,
			}
		}
	}
	return p, l
}

func drainLinkFrames(t *testing.T, l *Link) []map[string]any {
	t.Helper()
	var out []map[string]any
	for {
		select {
		case b := <-l.q:
			v, err := pyjson.Loads(bytes.TrimSpace(b))
			if err != nil {
				t.Fatalf("decode sent frame %q: %v", string(b), err)
			}
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("sent frame is not an object: %T", v)
			}
			out = append(out, m)
		default:
			return out
		}
	}
}

func mustLoadPyObj(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	v, err := pyjson.Loads(raw)
	if err != nil {
		t.Fatalf("pyjson.Loads: %v", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected JSON object, got %T", v)
	}
	return m
}

func TestPublicProtocolPeerEnvelopeVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "tests", "vectors", "peer-envelope.json")
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	for i, b := range rawBytes {
		if b >= 0x80 {
			t.Fatalf("peer-envelope.json must be pure ASCII (non-ASCII byte 0x%02x at offset %d)", b, i)
		}
	}
	var doc publicEnvDoc
	if err := json.Unmarshal(rawBytes, &doc); err != nil {
		t.Fatalf("unmarshal peer-envelope.json: %v", err)
	}
	if doc.V != 1 {
		t.Fatalf("unexpected v=%d", doc.V)
	}
	if len(doc.Negatives) != 7 {
		t.Fatalf("expected 7 negative vectors, got %d", len(doc.Negatives))
	}

	t.Run("ENV-1_frame_hex", func(t *testing.T) {
		wire, err := hex.DecodeString(doc.ENV1.FrameHex)
		if err != nil {
			t.Fatalf("decode frame_hex: %v", err)
		}
		got, err := mesh.ReadFrame(bytes.NewReader(wire), mesh.FrameMax)
		if err != nil {
			t.Fatalf("mesh.ReadFrame: %v", err)
		}
		dec := json.NewDecoder(bytes.NewReader(doc.ENV1.Frame))
		dec.UseNumber()
		var want map[string]any
		if err := dec.Decode(&want); err != nil {
			t.Fatalf("unmarshal ENV-1 frame: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("decoded ENV-1 frame mismatch:\ngot:  %#v\nwant: %#v", got, want)
		}
	})

	t.Run("ENV-1", func(t *testing.T) {
		t.Skip("not yet: fixed-clock nowMs + msgExpiry ts + own_limit_ms cap tracked in CLI 1.0.3")
	})

	t.Run("ENV-2", func(t *testing.T) {
		t.Skip("not yet: via / §8.4 (vmsg signing and verification) tracked in CLI 1.1.0")
	})

	t.Run("ENV-3", func(t *testing.T) {
		t.Skip("not yet: fixed-clock nowMs + msgExpiry ts + own_limit_ms cap tracked in CLI 1.0.3")
	})

	t.Run("ENV-4", func(t *testing.T) {
		p, l := newPublicVectorProxy(t, doc.Context, false, "")
		outer := mustLoadPyObj(t, doc.ENV4.Frame)
		m, ok := outer["m"].(map[string]any)
		if !ok {
			t.Fatalf("ENV-4 frame missing m object")
		}
		annStr, _ := m["ann"].(string)
		var annGot map[string]any
		if err := json.Unmarshal([]byte(annStr), &annGot); err != nil {
			t.Fatalf("unmarshal ENV-4 ann: %v", err)
		}
		if !reflect.DeepEqual(annGot, doc.ENV4.Announcement) {
			t.Fatalf("ENV-4 ann mismatch:\ngot:  %#v\nwant: %#v", annGot, doc.ENV4.Announcement)
		}

		p.onFrame(l, m)
		rt := p.routes[doc.Context.LinkAid]
		if rt == nil {
			t.Fatalf("ENV-4 did not install route for %s", doc.Context.LinkAid)
		}
		if rt.Name != doc.Context.LinkName || rt.Origin != doc.Context.LinkSub {
			t.Fatalf("unexpected route: name=%q origin=%q", rt.Name, rt.Origin)
		}
		slot, ok := rt.Slots["s1"]
		if !ok || slot.Launch != "aa495f9ea0bf0a0a" || slot.Seq != 3 || !pyjson.EqInt(slot.Epoch, 1) {
			t.Fatalf("unexpected slot s1: %+v", slot)
		}
		for _, capName := range []string{"rcpt", "ttl", DupRcptCap} {
			if !rt.Caps[capName] {
				t.Errorf("expected route cap %q to be recorded", capName)
			}
		}
		if p.byName[doc.Context.LinkName] != doc.Context.LinkAid {
			t.Fatalf("byName[%q] = %q, want %q", doc.Context.LinkName, p.byName[doc.Context.LinkName], doc.Context.LinkAid)
		}
	})

	for _, neg := range doc.Negatives {
		neg := neg
		t.Run(neg.ID, func(t *testing.T) {
			p, l := newPublicVectorProxy(t, doc.Context, true, doc.Context.LinkName)
			m := mustLoadPyObj(t, neg.M)
			p.onFrame(l, m)
			sent := drainLinkFrames(t, l)

			if neg.Expected == "ignored" {
				if len(sent) != 0 {
					t.Fatalf("%s: expected ignored (no frame sent), got %#v", neg.ID, sent)
				}
				return
			}

			if neg.Expected == "expired" {
				// ENV-N6 has rcpt=true so Go emits `rcpt expired` (detail `ttl`); without rcpt it emits `nack expired`.
				if len(sent) != 1 || sent[0]["op"] != "rcpt" || sent[0]["status"] != "expired" || sent[0]["detail"] != "ttl" {
					t.Fatalf("%s (rcpt=true): expected rcpt expired/ttl, got %#v", neg.ID, sent)
				}
				p2, l2 := newPublicVectorProxy(t, doc.Context, true, doc.Context.LinkName)
				m2 := mustLoadPyObj(t, neg.M)
				m2["rcpt"] = false
				p2.onFrame(l2, m2)
				sent2 := drainLinkFrames(t, l2)
				if len(sent2) != 1 || sent2[0]["op"] != "nack" || sent2[0]["reason"] != "expired" {
					t.Fatalf("%s (rcpt=false): expected nack expired, got %#v", neg.ID, sent2)
				}
				return
			}

			if len(sent) != 1 || sent[0]["op"] != "nack" || sent[0]["reason"] != neg.Expected {
				t.Fatalf("%s: expected nack %q, got %#v", neg.ID, neg.Expected, sent)
			}
		})
	}

	t.Run("reserved_and_unknown_ops", func(t *testing.T) {
		p, l := newPublicVectorProxy(t, doc.Context, true, doc.Context.LinkName)
		p.onFrame(l, map[string]any{"v": int64(1), "op": "ack", "msg_id": "x"})
		sent := drainLinkFrames(t, l)
		if len(sent) != 1 || sent[0]["op"] != "nack" || sent[0]["reason"] != "unsupported" {
			t.Fatalf("reserved op ack: expected nack unsupported, got %#v", sent)
		}

		p.onFrame(l, map[string]any{"v": int64(1), "op": "something-new"})
		if sent := drainLinkFrames(t, l); len(sent) != 0 {
			t.Fatalf("unknown op: expected ignored, got %#v", sent)
		}
	})
}
