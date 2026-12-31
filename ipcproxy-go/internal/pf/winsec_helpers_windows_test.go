//go:build windows

package pf

import "golang.org/x/sys/windows"

// Test-only (M1a review L3): it tightens an existing object, the create-then-tighten pattern production code
// must not use. The tests use it to build a private fixture after the fact.
// MakePrivate is pf_make_private on Windows (_pf_win_set_dacl): a protected DACL on an existing `path`, full
// control for us and SYSTEM, inherited below a folder.
func MakePrivate(path string, isDir bool) error {
	me, err := UserSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(PrivateSDDL(me, isDir))
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
