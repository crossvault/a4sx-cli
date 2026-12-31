package pf

// The Windows "ours and private" decision of cli/ipc_proxy.py (pf_acl_private, pf_owner_rights_ok, pf_trusted_sid),
// kept free of system calls so it is tested on every OS. pf_windows.go reads the owner and the DACL and asks this.

// Well-known SIDs the decision names (PF_TRUSTED_SIDS, PF_OWNER_RIGHTS).
const (
	SIDSystem         = "S-1-5-18"
	SIDAdministrators = "S-1-5-32-544"
	SIDOwnerRights    = "S-1-3-4"
)

// ACL access-mask bits (PF_WRITE_BITS, PF_SYNCHRONIZE): what counts as write access, and the one right an ACE may
// grant anyone without making the object less private.
const (
	ACLWriteBits   uint32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
	ACLSynchronize uint32 = 0x100000
)

// ACE is one DACL entry as pf_acl_private reads it: (type, flags, mask, sid). SID is "" for an ACE type whose
// SID isn't read (anything but access-allowed 0 and access-denied 1).
type ACE struct {
	Type  uint8
	Flags uint8
	Mask  uint32
	SID   string
}

// ACLPrivate is pf_acl_private: an object with owner `owner` and DACL `aces` (nullDACL: a NULL DACL, everyone gets
// everything) is private to `me`. writeOnly: only write access by anyone else counts (mask 0 or 0o022). An OWNER
// RIGHTS ACE is the owner's own access only when the owner is me or SYSTEM. adminMember is _pf_win_admin_member
// (#2110, A5): an enabled user account in the local Administrators group is trusted in an ACE; nil means no account
// is (fail closed).
func ACLPrivate(me, owner string, aces []ACE, nullDACL, writeOnly bool, adminMember func(string) bool) bool {
	if me == "" || nullDACL {
		return false
	}
	if owner != me && owner != SIDSystem && owner != SIDAdministrators {
		return false
	}
	rights := ^ACLSynchronize
	if writeOnly {
		rights = ACLWriteBits
	}
	for _, a := range aces {
		if a.Type == 1 || a.Flags&0x08 != 0 { // an access-denied ACE, or one that only children inherit
			continue
		}
		if a.Type != 0 { // object or callback ACEs: never ours, so not private
			return false
		}
		if a.Mask&rights == 0 {
			continue
		}
		if a.SID == SIDOwnerRights {
			if owner != me && owner != SIDSystem {
				return false
			}
			continue
		}
		if a.SID == me || a.SID == SIDSystem || a.SID == SIDAdministrators {
			continue
		}
		if adminMember != nil && adminMember(a.SID) {
			continue
		}
		return false
	}
	return true
}

// PrivateSDDL is _pf_win_private_sddl: a protected DACL with full control for `me` and SYSTEM only; on a directory
// also for what is created below it (object and container inherit).
func PrivateSDDL(me string, isDir bool) string {
	inh := ""
	if isDir {
		inh = "OICI"
	}
	return "D:P(A;" + inh + ";FA;;;" + me + ")(A;" + inh + ";FA;;;SY)"
}
