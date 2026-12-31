package pf

import "testing"

// The cases of pf_acl_private (cli/ipc_proxy.py), table-driven so the decision is checked on every OS.
func TestACLPrivate(t *testing.T) {
	const me, other, admin = "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002", "S-1-5-21-1-2-3-500"
	full := uint32(0x1F01FF)
	isAdmin := func(s string) bool { return s == admin }
	cases := []struct {
		name      string
		owner     string
		aces      []ACE
		null      bool
		writeOnly bool
		want      bool
	}{
		{"me and SYSTEM", me, []ACE{{0, 0, full, me}, {0, 0, full, SIDSystem}}, false, false, true},
		{"NULL DACL", me, nil, true, false, false},
		{"empty DACL", me, nil, false, false, true},
		{"owner is another user", other, []ACE{{0, 0, full, me}}, false, false, false},
		{"owner Administrators", SIDAdministrators, []ACE{{0, 0, full, me}}, false, false, true},
		{"another user reads", me, []ACE{{0, 0, full, me}, {0, 0, 0x120089, other}}, false, false, false},
		{"another user reads, write-only check", me, []ACE{{0, 0, 0x120089, other}}, false, true, true},
		{"another user writes, write-only check", me, []ACE{{0, 0, 0x2, other}}, false, true, false},
		{"only SYNCHRONIZE for another", me, []ACE{{0, 0, ACLSynchronize, other}}, false, false, true},
		{"denied ACE is skipped", me, []ACE{{1, 0, full, other}}, false, false, true},
		{"inherit-only ACE is skipped", me, []ACE{{0, 0x08, full, other}}, false, false, true},
		{"object ACE refuses", me, []ACE{{5, 0, full, ""}}, false, false, false},
		{"OWNER RIGHTS with me as owner", me, []ACE{{0, 0, full, SIDOwnerRights}}, false, false, true},
		{"OWNER RIGHTS with SYSTEM as owner", SIDSystem, []ACE{{0, 0, full, SIDOwnerRights}}, false, false, true},
		{"OWNER RIGHTS with Administrators as owner", SIDAdministrators, []ACE{{0, 0, full, SIDOwnerRights}}, false, false, false},
		{"admin member trusted", me, []ACE{{0, 0, full, admin}}, false, false, true},
		{"Everyone", me, []ACE{{0, 0, full, "S-1-1-0"}}, false, false, false},
	}
	for _, c := range cases {
		if got := ACLPrivate(me, c.owner, c.aces, c.null, c.writeOnly, isAdmin); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if ACLPrivate(me, me, []ACE{{0, 0, full, admin}}, false, false, nil) {
		t.Error("an admin member must not be trusted without the check (fail closed)")
	}
	if ACLPrivate("", "", nil, false, false, nil) {
		t.Error("an unknown self must never be private")
	}
}

func TestPrivateSDDL(t *testing.T) {
	if got := PrivateSDDL("S-1-5-21-9", true); got != "D:P(A;OICI;FA;;;S-1-5-21-9)(A;OICI;FA;;;SY)" {
		t.Errorf("dir: %s", got)
	}
	if got := PrivateSDDL("S-1-5-21-9", false); got != "D:P(A;;FA;;;S-1-5-21-9)(A;;FA;;;SY)" {
		t.Errorf("file: %s", got)
	}
}
