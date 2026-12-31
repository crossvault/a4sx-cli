//go:build unix

package proxy

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mesh"
)

// MeshInFlight is host_in_flight: true only while a message of ours that went out on THIS mesh link is "sent"
// (waits for its receipt).
func TestMeshInFlightOnlyForSentMessagesOnThatLink(t *testing.T) {
	p := bareProxy(t)
	ml := &mesh.MeshLink{Peer: "ins_" + "9", Aid: "I" + "x", Kind: "relay"}
	other := &mesh.MeshLink{Peer: "ins_" + "9", Aid: "I" + "x", Kind: "tls"}
	if p.MeshInFlight(ml) {
		t.Fatal("an unknown link has nothing in flight")
	}
	p.OnMeshLinkUp(ml)
	p.OnMeshLinkUp(other)
	if p.MeshInFlight(ml) {
		t.Fatal("nothing sent yet")
	}
	p.mu.Lock()
	l, lo := p.meshLinks[ml], p.meshLinks[other]
	p.dstate.Set("m-held", &dstate{peer: ml.Peer, link: l, state: "held"})
	p.dstate.Set("m-other", &dstate{peer: ml.Peer, link: lo, state: "sent"})
	p.mu.Unlock()
	if p.MeshInFlight(ml) {
		t.Fatal("a held message, or one sent on another link, is not in flight on this one")
	}
	if !p.MeshInFlight(other) {
		t.Fatal("the other link's sent message is in flight there")
	}
	p.mu.Lock()
	p.dstate.Set("m-sent", &dstate{peer: ml.Peer, link: l, state: "sent"})
	p.mu.Unlock()
	if !p.MeshInFlight(ml) {
		t.Fatal("a sent message on this link waits for its receipt")
	}
	p.mu.Lock()
	p.dstate.Pop("m-sent")
	p.mu.Unlock()
	if p.MeshInFlight(ml) {
		t.Fatal("confirmed: nothing in flight any more")
	}
}

// _unretire: a relayed link that comes back (OnMeshLinkUp again for the same mesh link while its proxy link is
// still alive) keeps its proxy link, so what went out on it stays its own (MeshInFlight, sweepLink); a link that
// went down gets a new one.
func TestOnMeshLinkUpReusesTheLiveProxyLinkOfARestoredLink(t *testing.T) {
	p := bareProxy(t)
	ml := &mesh.MeshLink{Peer: "ins_" + "9", Aid: "I" + "x", Kind: "relay"}
	p.OnMeshLinkUp(ml)
	p.mu.Lock()
	first := p.meshLinks[ml]
	p.dstate.Set("m1", &dstate{peer: ml.Peer, link: first, state: "sent"})
	p.mu.Unlock()
	direct := &mesh.MeshLink{Peer: ml.Peer, Aid: ml.Aid, Kind: "tls"}
	p.OnMeshLinkUp(direct) // the direct link took the peer over; the relayed one retires
	p.OnMeshLinkUp(ml)     // ... and is restored
	p.mu.Lock()
	again, cur := p.meshLinks[ml], p.links[ml.Peer]
	p.mu.Unlock()
	if again != first || cur != first {
		t.Fatal("the restored link must keep its proxy link (and be the peer's link again)")
	}
	if !p.MeshInFlight(ml) {
		t.Fatal("what went out on it before the restore is still in flight on it")
	}
	p.OnMeshLinkDown(ml)
	p.OnMeshLinkUp(ml)
	p.mu.Lock()
	fresh := p.meshLinks[ml]
	p.mu.Unlock()
	if fresh == nil || fresh == first {
		t.Fatal("a link that went down gets a new proxy link")
	}
}

// The env wiring: only A4SX_IPC_TEST_NO_RELAY_UPGRADE=1, through MainRun's --config path, sets the switch; the
// config's own key is overwritten by the env (never taken from the file), and a --mesh config never has it.
func TestNoRelayUpgradeSwitchComesFromTheEnvOnly(t *testing.T) {
	for _, tc := range []struct {
		conf any
		env  string
		want bool
	}{{nil, "1", true}, {nil, "", false}, {nil, "0", false}, {nil, "true", false}, {true, "", false}, {true, "1", true}} {
		t.Setenv(NoRelayUpgradeEnv, tc.env)
		mc := map[string]any{"mesh_id": "msh_x"}
		if tc.conf != nil {
			mc[noRelayUpgradeKey] = tc.conf
		}
		meshConfigNoRelayUpgrade(mc)
		cfg, err := buildMeshConfig(&Proxy{Agent: "a"}, mc)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.NoRelayUpgrade != tc.want {
			t.Fatalf("conf %v env %q: %v", tc.conf, tc.env, cfg.NoRelayUpgrade)
		}
	}
	t.Setenv(NoRelayUpgradeEnv, "1")
	cfg, _ := buildMeshConfig(&Proxy{Agent: "a"}, map[string]any{"mesh_id": "msh_x"}) // a --mesh cell's config
	if cfg.NoRelayUpgrade {
		t.Fatal("the env alone (no --config) set the switch")
	}
}
