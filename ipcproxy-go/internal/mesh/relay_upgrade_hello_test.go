package mesh

import (
	"encoding/json"
	"net"
	"testing"
)

// handshakePair runs DialTLS (cfgA) against ServeTLS (cfgB) and returns the dialler's and the listener's results.
func handshakePair(t *testing.T, cfgA, cfgB HandshakeConfig) (cli, srv *HandshakeResult) {
	t.Helper()
	c1, c2 := net.Pipe()
	type out struct {
		res *HandshakeResult
		err error
	}
	ch := make(chan out, 1)
	go func() {
		r, err := ServeTLS(c2, cfgB, "", "")
		ch <- out{r, err}
	}()
	cli, err := DialTLS(c1, cfgA, "msh_1", "ins_b", cfgB.Identity.S256)
	if err != nil {
		t.Fatalf("DialTLS: %v", err)
	}
	o := <-ch
	if o.err != nil {
		t.Fatalf("ServeTLS: %v", o.err)
	}
	// close the pipe ends, not the TLS conns: a close_notify on an unread pipe waits out tls' 5 s write deadline
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })
	return cli, o.res
}

// Both read sites (ServeTLS for the dialler's hello, DialTLS for the listener's) take the flag as Python's
// `fr.get("relay_upgrade") == 1`: 1, 1.0, 1e0 and true count; 2, 0, false, "1" and a missing key don't.
func TestRelayUpgradeFlagReadAtBothHandshakeSites(t *testing.T) {
	baseA, baseB := makePairConfigs(t) // one RSA key for every case (each handshake takes fresh nonces)
	for _, c := range []struct {
		name string
		v    any
		want bool
	}{
		{"1", 1, true}, {"1.0", json.Number("1.0"), true}, {"1e0", json.Number("1e0"), true}, {"true", true, true},
		{"2", 2, false}, {"0", 0, false}, {"false", false, false}, {"string", "1", false},
		{"missing", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			// the dialler sends it: ServeTLS reads it
			cfgA, cfgB := baseA, baseB
			cfgA.testHello = map[string]any{RelayUpgradeK: c.v}
			cli, srv := handshakePair(t, cfgA, cfgB)
			if srv.PeerUpgrades != c.want || !cli.PeerUpgrades {
				t.Fatalf("ServeTLS read %v as %v (dialler side %v)", c.v, srv.PeerUpgrades, cli.PeerUpgrades)
			}
			// the listener sends it: DialTLS reads it
			cfgA, cfgB = baseA, baseB
			cfgB.testHello = map[string]any{RelayUpgradeK: c.v}
			cli, srv = handshakePair(t, cfgA, cfgB)
			if cli.PeerUpgrades != c.want || !srv.PeerUpgrades {
				t.Fatalf("DialTLS read %v as %v (listener side %v)", c.v, cli.PeerUpgrades, srv.PeerUpgrades)
			}
		})
	}
}

// With the tests-only switch, OUR hello leaves the flag out, from either side; the other end still says it.
func TestNoRelayUpgradeLeavesTheFlagOutOfOurHello(t *testing.T) {
	cfgA, cfgB := makePairConfigs(t)
	cfgA.NoRelayUpgrade = true // the dialler (DialTLS) is silent
	cli, srv := handshakePair(t, cfgA, cfgB)
	if srv.PeerUpgrades || !cli.PeerUpgrades {
		t.Fatalf("silent dialler: listener read %v, dialler read %v", srv.PeerUpgrades, cli.PeerUpgrades)
	}
	cfgA, cfgB = makePairConfigs(t)
	cfgB.NoRelayUpgrade = true // the listener (ServeTLS) is silent
	cli, srv = handshakePair(t, cfgA, cfgB)
	if cli.PeerUpgrades || !srv.PeerUpgrades {
		t.Fatalf("silent listener: dialler read %v, listener read %v", cli.PeerUpgrades, srv.PeerUpgrades)
	}
}
