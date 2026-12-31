package proxy

import (
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// A cell that is only reachable through the relay gets its row before any link to it exists: without a row, Claude Code
// can't write to it, and without a message no link is ever made. Two cells under one name still get none.
func TestARelayOnlyCellGetsItsRowBeforeAnyLink(t *testing.T) {
	p := queueCell(t)
	p.mesh.Host = p
	eve, bob1, bob2, off := "I"+strings.Repeat("3", 43), "I"+strings.Repeat("1", 43), "I"+strings.Repeat("2", 43), "I"+strings.Repeat("4", 43)
	var flows []any
	p.mu.Lock()
	for _, a := range []string{eve, bob1, bob2, off} {
		flows = append(flows, map[string]any{"from_aid": p.mesh.Ident.Aid, "to_aid": a, "direction": "both"},
			map[string]any{"from_aid": p.Aid, "to_aid": a, "direction": "both"})
		p.meshAids[a] = true
	}
	p.mu.Unlock()
	p.flows = NewFlowSource(p, "", flows)
	rec := func(iid, aid, name string, relay bool) *mesh.PeerRecord {
		return &mesh.PeerRecord{MeshID: p.mesh.MeshID, InstanceID: iid, Aid: aid, Name: name, Until: time.Now().Add(time.Minute), HasRelay: relay}
	}
	p.mesh.SetPeersForTest(map[string]*mesh.PeerRecord{
		"ins_eve":  rec("ins_eve", eve, "eve", true),
		"ins_bob1": rec("ins_bob1", bob1, "bob", true),
		"ins_bob2": rec("ins_bob2", bob2, "bob", true),
		"ins_off":  rec("ins_off", off, "off", false),
	})
	rows := map[string]string{}
	p.testSpawnMirror = func(name, aid string) *Mirror {
		rows[name] = aid
		return nil
	}
	p.sup = newSupervisor()
	t.Cleanup(func() { close(p.sup.jobs) })
	p.SyncMirrors()
	delete(rows, "alice") // the rig's own cell, with a route
	if len(rows) != 1 || rows["eve"] != eve {
		t.Fatalf("rows = %v, want only eve's", rows)
	}
}
