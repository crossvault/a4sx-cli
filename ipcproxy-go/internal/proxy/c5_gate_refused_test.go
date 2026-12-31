package proxy

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// TestMeshGateRefusedBackwardsCompat verifies that both older peers (1.0.3/1.0.5/1.0.6 wire form:
// notice:gate_refused without reason) and newer peers (notice:gate_refused with a grant reason)
// are handled cleanly by OnMeshNotice, clearing the pending outbox entry without error.
func TestMeshGateRefusedBackwardsCompat(t *testing.T) {
	f := newAttachFixture(t)
	f.p.dstate, f.p.swept = NewOMap[string, *dstate](), NewOMap[string, sweptEnt]()
	f.p.sentCopy = NewOMap[string, *sentCopyEnt]()
	f.p.nativeOut = NewOMap[string, string]()
	f.p.flows = &FlowSource{}
	f.p.meshLinks = map[*mesh.MeshLink]*Link{}
	f.p.outbox = NewOMap[string, outboxEnt]()
	f.p.harnessOn.Store(true)

	ml := &mesh.MeshLink{Peer: "ins_bob", Aid: "Ibob", Name: "bob", Kind: "tls"}
	l := newLink(f.p, "ins_bob", nil, nil)
	l.Mesh = true
	l.MeshLink = ml
	l.Entry = &RegEntry{Aid: "Ibob", Name: "bob"}
	f.p.meshLinks[ml] = l

	for _, tc := range []struct {
		mid    string
		reason string
	}{
		{mid: "M-old-peer-1", reason: ""},
		{mid: "M-new-peer-1", reason: "not_granted"},
	} {
		f.p.outbox.Set(tc.mid, outboxEnt{target: "bob", peer: "ins_bob"})
		f.p.dstate.Set(tc.mid, &dstate{to: "bob", peer: "ins_bob", t: mono(), state: "sent"})
		f.p.OnMeshNotice(ml, "gate_refused", tc.reason, tc.mid)
		if _, stillPending := f.p.outbox.Get(tc.mid); stillPending {
			t.Fatalf("OnMeshNotice(gate_refused, %q) left %s pending in outbox", tc.reason, tc.mid)
		}
	}
}
