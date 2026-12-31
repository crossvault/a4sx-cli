package mesh

import (
	"encoding/json"
	"math/big"
	"strconv"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func TestPolicyEngineGrantsUnattendedAndRollbackFailClosed(t *testing.T) {
	peerA := "ins_" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	peerB := "ins_" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	hexA, _ := PeerHex(peerA)
	hexB, _ := PeerHex(peerB)

	launch, _ := ParseLaunchMode("permission_bypass=1,auto_allow_ipc=1") // what the a4sx launcher passes
	own := "ins_00000000000000000000000000000001"
	pe := NewPolicyEngine("msh_1", own, "mbr_me", launch)
	rules, ok := ParseAccessRules(map[string]any{
		"v": 1, "sub": own, "policy_rev": 5,
		"attended": false,
		"peers": map[string]any{
			hexA: int(GrantOut | GrantIn),
			hexB: int(GrantOut | GrantIn | GrantInNamed),
		},
	}, own)
	if !ok {
		t.Fatal("valid access rules rejected")
	}
	accepted, rolled := pe.ApplyRules(rules)
	if !accepted || rolled {
		t.Fatalf("expected accepted=true rolled=false, got %v %v", accepted, rolled)
	}

	// Own member allowed with plain GrantIn even while unattended
	if r := pe.CheckMessage("msh_1", peerA, "mbr_me", "message", "in"); r != "" {
		t.Fatalf("own member should be allowed, got %q", r)
	}
	// Another person's cell with only GrantIn (no GrantInNamed) while unattended -> "unattended" (R1)
	if r := pe.CheckMessage("msh_1", peerA, "mbr_other", "message", "in"); r != "unattended" {
		t.Fatalf("expected unattended refusal, got %q", r)
	}
	// Another person's cell with GrantInNamed -> allowed
	if r := pe.CheckMessage("msh_1", peerB, "mbr_other", "message", "in"); r != "" {
		t.Fatalf("named grant should allow unattended inbound, got %q", r)
	}

	// Reachability diff detects lost peer when removed in rev 6
	before := pe.Reach(nil)
	rules6, _ := ParseAccessRules(map[string]any{
		"v": 1, "sub": own, "policy_rev": 6, "attended": true, "peers": map[string]any{hexB: int(GrantOut | GrantIn)},
	}, own)
	pe.ApplyRules(rules6)
	diff := DiffReach(before, pe.Reach(nil))
	if len(diff.LostIn) != 1 || diff.LostIn[0] != peerA || len(diff.LostOut) != 1 || diff.LostOut[0] != peerA {
		t.Fatalf("unexpected reach diff: %+v", diff)
	}

	// Revision rollback (rev 5 < 6) MUST fail closed ("rules_unavailable")
	accepted, rolled = pe.ApplyRules(rules)
	if accepted || !rolled || !pe.FailClosed {
		t.Fatalf("expected rollback fail-closed, got accepted=%v rolled=%v failClosed=%v", accepted, rolled, pe.FailClosed)
	}
	if r := pe.CheckMessage("msh_1", peerB, "mbr_me", "message", "out"); r != "rules_unavailable" {
		t.Fatalf("expected rules_unavailable after rollback, got %q", r)
	}
	if pe.LinkAllowed("msh_1", peerB) {
		t.Fatal("LinkAllowed must fail closed after revision rollback")
	}
}

func TestNetFilterDialableSiteAndBudget(t *testing.T) {
	// Cloud metadata, RFC1918, Teredo, NAT64-to-metadata, and low ports must be refused for direct dials
	for _, bad := range []struct {
		addr string
		port int
	}{
		{"169.254.169.254", 8443},
		{"10.0.0.5", 8443},
		{"127.0.0.1", 8443},
		{"::ffff:169.254.169.254", 8443},
		{"64:ff9b::169.254.169.254", 8443},
		{"2001:0000:4136:e378:8000:63bf:3fff:fdd2", 8443},
		{"1.1.1.1", 443},
		{"not-an-ip", 8443},
	} {
		if Dialable(bad.addr, bad.port, false) {
			t.Fatalf("Dialable(%q, %d) must be false", bad.addr, bad.port)
		}
	}
	if !Dialable("1.1.1.1", 8443, false) {
		t.Fatal("public IPv4 on high port must be dialable")
	}
	if !Dialable("127.0.0.1", 8443, true) {
		t.Fatal("loopback with allowLoopback=true must be dialable")
	}

	// Same-site filter: RFC1918 & ULA allowed, metadata/CGNAT/loopback/public refused
	if !SiteAddrOK("192.168.1.50", 8443, false) || !SiteAddrOK("fd12::1", 8443, false) {
		t.Fatal("RFC1918 and ULA must pass SiteAddrOK")
	}
	if SiteAddrOK("169.254.169.254", 8443, false) || SiteAddrOK("fd00:ec2::254", 8443, false) ||
		SiteAddrOK("100.64.0.1", 8443, false) || SiteAddrOK("1.1.1.1", 8443, false) {
		t.Fatal("metadata, CGNAT, and public IPs must fail SiteAddrOK")
	}

}

// TestLaunchModeR1 is #3029 BLOCK (1): the launcher's own value `permission_bypass=1,auto_allow_ipc=1` must count as
// unattended (R1), and only BOTH values false counts as attended (mesh_launch_unattended). The Python-generated
// vectors (TestPolicyNetfilterFromPython) cover the full grid; this table keeps the cases in Go too.
func TestLaunchModeR1(t *testing.T) {
	for _, c := range []struct {
		in         string
		ok         bool
		unattended bool
	}{
		{"permission_bypass=1,auto_allow_ipc=1", true, true},
		{"permission_bypass=1,auto_allow_ipc=0", true, true},
		{"permission_bypass=0,auto_allow_ipc=1", true, true},
		{"permission_bypass=0,auto_allow_ipc=0", true, false},
		{"auto_allow_ipc=0,permission_bypass=0", true, false},
		{"bypass", false, true},
		{"attended", false, true},
		{"", false, true},
		{"permission_bypass=0", false, true},
		{"permission_bypass=0,permission_bypass=0", false, true},
		{"permission_bypass=0,permission_bypass=1,auto_allow_ipc=0", false, true},
		{"permission_bypass=0,auto_allow_ipc=0,x=1", false, true},
		{"permission_bypass=false,auto_allow_ipc=false", false, true},
		{"permission_bypass=0 ,auto_allow_ipc=0", false, true},
	} {
		lm, ok := ParseLaunchMode(c.in)
		if ok != c.ok || (lm != nil) != ok || LaunchIsUnattended(lm) != c.unattended {
			t.Fatalf("%q: ok=%v unattended=%v, want ok=%v unattended=%v", c.in, ok, LaunchIsUnattended(lm), c.ok, c.unattended)
		}
	}
	if !LaunchIsUnattended(nil) {
		t.Fatal("no launch mode must count as unattended")
	}
	if LaunchModeFromConfig(map[string]any{"permission_bypass": false, "auto_allow_ipc": false}) == nil ||
		LaunchModeFromConfig(map[string]any{"permission_bypass": 0, "auto_allow_ipc": false}) != nil ||
		LaunchModeFromConfig("permission_bypass=0,auto_allow_ipc=0") != nil {
		t.Fatal("LaunchModeFromConfig must take only a dict of two booleans")
	}
	lm, _ := ParseLaunchMode("permission_bypass=1,auto_allow_ipc=0")
	if got := pyjson.Dumps(lm.MintValue()); got != `{"permission_bypass": true, "auto_allow_ipc": false}` {
		t.Fatalf("mint launch_mode = %s", got)
	}
	// R1 end to end: an attended registry list, another member's cell, only the plain `in` bit.
	rules := &AccessRules{Rev: big.NewInt(1), Attended: true, Peers: map[string]int64{"aa": GrantIn}}
	if r := GrantsRefusal(rules, lm, "aa", false, "message", "in"); r != "unattended" {
		t.Fatalf("launcher-started cell (bypass=1) took a plain-in message from another member: %q", r)
	}
	att, _ := ParseLaunchMode("permission_bypass=0,auto_allow_ipc=0")
	if r := GrantsRefusal(rules, att, "aa", false, "message", "in"); r != "" {
		t.Fatalf("attended cell refused a plain-in message: %q", r)
	}
}

// TestDialableIsGlobalTable is #3029 BLOCK (2): the ranges netip's IsGlobalUnicast lets through but the shared
// list (dialRefusedNets) refuses, and the Tailscale ULA prefix SiteAddrOK must refuse.
func TestDialableIsGlobalTable(t *testing.T) {
	for _, c := range []struct {
		addr string
		want bool
	}{
		{"2001:db8::1", false},         // documentation
		{"100::1", false},              // discard-only
		{"2001:2::1", false},           // benchmarking
		{"2001:10::1", false},          // ORCHID
		{"2001:1ff:ffff::1", false},    // 2001::/23 (IETF protocol assignments)
		{"2001:3::1", false},           // AMT: in 2001::/23, as on the server
		{"2001:20::1", false},          // ORCHIDv2: the same
		{"2001:4:112::1", false},       // AS112-v6: the same
		{"2001:1::1", false},           // the same
		{"2001:1::3", false},           // the same
		{"3fff::1", false},             // documentation (RFC 9637)
		{"3fff:1000::1", true},         // just after 3fff::/20
		{"4000::1", false},             // not global unicast (2000::/3)
		{"fec0::1", false},             // site-local
		{"192.88.99.1", false},         // 6to4 relay anycast
		{"::1.1.1.1", false},           // IPv4-compatible
		{"2606:4700:4700::1111", true}, // public
		{"::ffff:1.1.1.1", false},      // mapped: as on the server and on an older Python
		{"::ffff:100.64.0.1", false},   // mapped CGNAT (IPv4 form is not global)
		{"::ffff:192.0.0.9", false},    // mapped
		{"192.0.0.9", false},           // 192.0.0.0/24, as on the server
		{"192.0.0.170", false},         // NAT64 discovery
		{"255.255.255.255", false},     // broadcast
		{"224.0.0.1", false},           // multicast (is_global but refused)
		{"ff0e::1", false},             // global-scope multicast
		{"64:ff9b::1.1.1.1", true},     // NAT64 of a public address
		{"64:ff9b:1::1", false},        // local-use NAT64
		{"2002:0101:0101::1", false},   // 6to4: 2002::/16 is not global
		{"fd7a:115c:a1e0::1", false},   // Tailscale ULA
	} {
		if got := Dialable(c.addr, 8443, false); got != c.want {
			t.Fatalf("Dialable(%q) = %v, want %v", c.addr, got, c.want)
		}
	}
	if Dialable("::ffff:127.0.0.1", 8443, true) {
		t.Fatal("a mapped loopback must not pass allowLoopback")
	}
	for _, c := range []struct {
		addr string
		want bool
	}{
		{"fd7a:115c:a1e0::1", false},
		{"fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff", false},
		{"fd7a:115c:a1e1::1", true},
		{"fd7a:115c:a1df:ffff::1", true},
		{"100.64.0.1", false},
		{"100.127.255.255", false},
		{"10.1.2.3", true},
		{"fe80::1", false},
		{"fd00:ec2::254", false},
	} {
		if got := SiteAddrOK(c.addr, 8443, false); got != c.want {
			t.Fatalf("SiteAddrOK(%q) = %v, want %v", c.addr, got, c.want)
		}
	}
}

// TestDialBudget ports MeshDialBudget's limits: 6 a minute to one addr:port, 60 in all, punch retries in the total
// only and at most 40 of it.
func TestDialBudget(t *testing.T) {
	now := time.Unix(1700000000, 0)
	b := NewDialBudget()
	b.Now = func() time.Time { return now }
	for i := 0; i < DialPerAddrMin; i++ {
		if !b.Take("1.1.1.1", 8443, false) {
			t.Fatalf("cold dial %d refused", i)
		}
	}
	if b.Take("1.1.1.1", 8443, false) {
		t.Fatal("7th cold dial to one addr:port within a minute allowed")
	}
	if !b.Take("1.1.1.1", 8444, false) || !b.Take("1.1.1.1", 8443, true) {
		t.Fatal("another port, or a punch retry, must not use the per-addr budget")
	}
	for i := 0; i < 2*DialPerAddrMin; i++ { // punch retries never fill the per-addr budget
		if !b.Take("5.5.5.5", 9000, true) {
			t.Fatalf("punch %d refused", i)
		}
	}
	for i := 0; i < DialPerAddrMin; i++ {
		if !b.Take("5.5.5.5", 9000, false) {
			t.Fatalf("cold dial %d after punches refused", i)
		}
	}
	now = now.Add(60 * time.Second)
	if !b.Take("1.1.1.1", 8443, false) {
		t.Fatal("the per-addr budget must refill after 60 s")
	}
	b = NewDialBudget()
	b.Now = func() time.Time { return now }
	for i := 0; i < PunchTotalMin; i++ {
		if !b.Take("2.2.2.2", 9000, true) {
			t.Fatalf("punch %d refused", i)
		}
	}
	if b.Take("2.2.2.2", 9001, true) {
		t.Fatal("41st punch retry within a minute allowed")
	}
	for i := 0; i < DialTotalMin-PunchTotalMin; i++ {
		if !b.Take("3.3.3."+strconv.Itoa(i), 9000, false) {
			t.Fatalf("cold dial %d refused while punches hold 40", i)
		}
	}
	if b.Take("4.4.4.4", 9000, false) {
		t.Fatal("61st dial within a minute allowed")
	}
}

// TestParseAccessRulesLikeMeshRulesOk keeps mesh_rules_ok's checks in a Go table too (the Python vectors in
// TestPolicyNetfilterFromPython are the reference).
func TestParseAccessRulesLikeMeshRulesOk(t *testing.T) {
	own := "ins_" + "ffffffffffffffffffffffffffffffff"
	peer := "0123456789abcdef0123456789abcdef"
	mk := func(edit func(m map[string]any)) map[string]any {
		m := map[string]any{"v": 1, "sub": own, "policy_rev": 3, "attended": true, "peers": map[string]any{peer: 5}}
		edit(m)
		return m
	}
	for _, c := range []struct {
		name string
		raw  map[string]any
		want bool
	}{
		{"ok", mk(func(map[string]any) {}), true},
		{"v2", mk(func(m map[string]any) { m["v"] = 2 }), false},
		{"no v", mk(func(m map[string]any) { delete(m, "v") }), false},
		{"v true", mk(func(m map[string]any) { m["v"] = true }), true},
		{"other sub", mk(func(m map[string]any) { m["sub"] = "ins_" + peer }), false},
		{"rev key only", mk(func(m map[string]any) { delete(m, "policy_rev"); m["rev"] = 3 }), false},
		{"negative rev", mk(func(m map[string]any) { m["policy_rev"] = -1 }), false},
		{"own peer", mk(func(m map[string]any) { m["peers"] = map[string]any{own[4:]: 1} }), false},
		{"bits too big", mk(func(m map[string]any) { m["peers"] = map[string]any{peer: RulesValueMax} }), false},
	} {
		if _, ok := ParseAccessRules(c.raw, own); ok != c.want {
			t.Fatalf("%s: ok=%v want %v", c.name, ok, c.want)
		}
	}
}

// TestAddrFormsRefuseZoneIDs: a scoped literal (`%zone`) is never a candidate, for Dialable or SiteAddrOK, as
// mesh_addr_forms refuses any "%" before parsing (netip.ParseAddr would accept an IPv6 zone).
func TestAddrFormsRefuseZoneIDs(t *testing.T) {
	for _, a := range []string{"fe80::1%eth0", "fe80::1%1", "2606:4700:4700::1111%eth0", "fd12::1%en0", "fd12::1%",
		"1.1.1.1%eth0", "%"} {
		if Dialable(a, 8443, false) || Dialable(a, 8443, true) || SiteAddrOK(a, 8443, false) || SiteAddrOK(a, 8443, true) {
			t.Fatalf("%q with a zone ID was accepted", a)
		}
	}
	if !Dialable("2606:4700:4700::1111", 8443, false) || !SiteAddrOK("fd12::1", 8443, false) {
		t.Fatal("the same literals without a zone must pass")
	}
}

// TestDialBudgetZeroValue: a DialBudget built without NewDialBudget must not panic and keeps Python's limits.
func TestDialBudgetZeroValue(t *testing.T) {
	var b DialBudget
	for i := 0; i < DialPerAddrMin; i++ {
		if !b.Take("1.1.1.1", 8443, false) {
			t.Fatalf("zero-value budget refused cold dial %d", i)
		}
	}
	if b.Take("1.1.1.1", 8443, false) {
		t.Fatal("zero-value budget allowed a 7th dial to one addr:port")
	}
	now := time.Unix(1700000000, 0)
	pb := &DialBudget{Now: func() time.Time { return now }}
	for i := 0; i < PunchTotalMin; i++ {
		if !pb.Take("2.2.2.2", 9000, true) {
			t.Fatalf("punch %d refused", i)
		}
	}
	if pb.Take("2.2.2.2", 9000, true) {
		t.Fatal("zero-value budget allowed a 41st punch")
	}
}

// TestPolicyRevAnySize: policy_rev is a Python int of any size (mesh_rules_ok), so 2^63 and above are accepted and
// ordered (a lower one after a higher one still fails closed).
func TestPolicyRevAnySize(t *testing.T) {
	own := "ins_" + "ffffffffffffffffffffffffffffffff"
	mk := func(rev string) map[string]any {
		return map[string]any{"v": json.Number("1"), "sub": own, "policy_rev": json.Number(rev), "attended": true,
			"peers": map[string]any{}}
	}
	pe := NewPolicyEngine("msh_1", own, "mbr_me", nil)
	for _, c := range []struct {
		rev      string
		ok       bool
		accepted bool
	}{
		{"9223372036854775807", true, true},
		{"9223372036854775808", true, true},
		{"340282366920938463463374607431768211456", true, true},
		{"9223372036854775809", true, false}, // lower than the last accepted: rollback, fail closed
		{"1e30", false, false},
		{"-9223372036854775809", false, false},
	} {
		r, ok := ParseAccessRules(mk(c.rev), own)
		if ok != c.ok {
			t.Fatalf("policy_rev %s: ok=%v want %v", c.rev, ok, c.ok)
		}
		if ok {
			if acc, _ := pe.ApplyRules(r); acc != c.accepted {
				t.Fatalf("policy_rev %s: accepted=%v want %v", c.rev, acc, c.accepted)
			}
		}
	}
}
