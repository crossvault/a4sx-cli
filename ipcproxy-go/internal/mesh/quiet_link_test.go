package mesh

import (
	"slices"
	"testing"
	"time"
)

type linkNoticeHost struct {
	*stubHost
	said []string
}

func (h *linkNoticeHost) OnMeshLinkNotice(_ *MeshLink, code string, _ bool) {
	h.said = append(h.said, code)
}

// A Python dialler up to CLI 1.0.2 that never got our hello closes with protocol_error after its 10 s: as the first
// frame on a link we accepted, late, that is a lost connection for the person; every other protocol_error is told.
func TestLateFirstProtocolErrorIsALostConnection(t *testing.T) {
	pong := map[string]any{"t": "pong"} // any frame counts; a pong needs no answer
	refusal := map[string]any{"t": "close", "code": "protocol_error"}
	for _, c := range []struct {
		name     string
		outbound bool
		upFor    time.Duration
		frames   []map[string]any
		want     string
	}{
		{"late and first", false, LateRefusal, []map[string]any{refusal}, "keepalive_timeout"},
		{"early", false, 0, []map[string]any{refusal}, "protocol_error"},
		{"late, after another frame", false, LateRefusal, []map[string]any{pong, refusal}, "protocol_error"},
		{"late, on a link we dialled", true, LateRefusal, []map[string]any{refusal}, "protocol_error"},
		{"late, another code", false, LateRefusal, []map[string]any{{"t": "close", "code": "revoked"}}, "revoked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, sh := stubMode(t, Config{})
			h := &linkNoticeHost{stubHost: sh}
			m.Host = h
			conn := fakeLink(t, "ins_b", "tls").Conn
			ml := newMeshLink(&HandshakeResult{Conn: conn, Peer: &PeerClaims{Sub: "ins_b"}}, "tls", "bob", c.outbound)
			ml.upAt = ml.upAt.Add(-c.upFor)
			for _, fr := range c.frames {
				m.onLinkFrame(ml, fr)
			}
			if !slices.Equal(h.said, []string{c.want}) {
				t.Fatalf("told %v, want %s", h.said, c.want)
			}
			if code, _ := c.frames[len(c.frames)-1]["code"].(string); ml.RemoteCode != code || ml.Alive() {
				t.Fatalf("remote code %q, alive %v", ml.RemoteCode, ml.Alive())
			}
		})
	}
}
