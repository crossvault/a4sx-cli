//go:build windows

package install

import "testing"

// The rights of C:\Program Files, as Windows 11 has them (read with Get-Acl).
func TestProgramFilesRightsAreTrusted(t *testing.T) {
	const user = "S-1-5-21-1-2-3-1001"
	const programFiles = "D:PAI(A;OICIIO;GA;;;CO)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;SY)(A;OICIIO;GA;;;BA)(A;;0x1301bf;;;BA)" +
		"(A;OICIIO;GXGR;;;BU)(A;;0x1200a9;;;BU)(A;CIIO;GA;;;" + trustedInstallerSID + ")(A;;FA;;;" + trustedInstallerSID + ")(A;;0x1200a9;;;AC)"
	if !isTrustedWindowsOwner(trustedInstallerSID, user) || sddlGrantsNonOwnerWrite(programFiles, user) {
		t.Error("Program Files refused")
	}
	for name, sddl := range map[string]string{
		"CREATOR OWNER on the folder itself": "D:P(A;;GA;;;CO)(A;;FA;;;BA)",
		"inherit-only for everybody":         "D:P(A;OICIIO;GA;;;WD)(A;;FA;;;BA)",
		"inherit-only for signed-in users":   "D:P(A;OICIIO;SDGXGWGR;;;AU)(A;;FA;;;BA)",
		"another service":                    "D:P(A;;FA;;;S-1-5-80-1-2-3-4-5)(A;;FA;;;BA)",
	} {
		if !sddlGrantsNonOwnerWrite(sddl, user) {
			t.Errorf("%s accepted: %s", name, sddl)
		}
	}
	if isTrustedWindowsOwner("S-1-5-80-1-2-3-4-5", user) {
		t.Error("owner of another service accepted")
	}
}
