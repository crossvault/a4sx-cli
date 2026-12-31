//go:build unix

package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// F3 (H9): a peer's perm:"bypass" never reaches the harness as bypass, listed in the retired
// trust_remote_bypass or not; a config that still has the key says config_ignored once.
func TestPeerBypassClaimNeverReachesTheHarness(t *testing.T) {
	for _, listed := range []bool{true, false} {
		p := bareProxy(t)
		conf := map[string]any{}
		if listed {
			conf["trust_remote_bypass"] = []any{"alice"}
		}
		p.conf = conf
		p.retiredTrustBypass(conf)
		fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer syscall.Close(fds[1])
		p.hostHold = NewHostHold(p, fds[0])
		defer p.hostHold.conn.Close()
		l := newLink(p, "p-x", nil, nil)
		fr := map[string]any{"msg_id": "m-" + strconv.FormatBool(listed), "perm": "bypass", "body": "hi",
			"from": map[string]any{"aid": p.byName["alice"], "name": "alice"}, "to": map[string]any{"aid": p.Aid},
			"hop": map[string]any{"count": json.Number("1"), "path": []any{"p-x"}}, "origin_proxy": "p-x"}
		mk := &msgMarks{}
		p.onMsg(l, fr, mk)
		handed := mk.handed
		hs := p.hostHold.held.Values()
		if !handed || len(hs) != 1 {
			log, _ := os.ReadFile(filepath.Join(p.State, "proxy.log"))
			t.Fatalf("listed %v: the message was not held (handed %v, %d held); log:\n%s", listed, handed, len(hs), log)
		}
		if hs[0].mode != "prompting" {
			t.Fatalf("listed %v: a peer's perm %q reached the harness as %q", listed, fr["perm"], hs[0].mode)
		}
		log, _ := os.ReadFile(filepath.Join(p.State, "proxy.log"))
		said := strings.Count(string(log), `"ev": "config_ignored", "key": "trust_remote_bypass"`)
		if (said == 1) != listed {
			t.Fatalf("listed %v: config_ignored said %d times:\n%s", listed, said, log)
		}
	}
}
