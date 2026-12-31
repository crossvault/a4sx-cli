//go:build windows

package status

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestIsReparseOrSymlinkFailsClosedOnError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist-a4sx.exe")
	if !isReparseOrSymlink(missing) {
		t.Fatalf("isReparseOrSymlink(%q) = false, want true (fail closed on GetFileAttributes error)", missing)
	}
	if !isReparseOrSymlink("bad\x00path") {
		t.Fatalf("isReparseOrSymlink with NUL byte = false, want true (fail closed)")
	}
}

func TestWindowsOwnerAndSDDLCheck(t *testing.T) {
	const (
		userSID       = "S-1-5-21-1000-2000-3000-1001"
		otherUserSID  = "S-1-5-21-9999-8888-7777-1002"
		localAdminSID = "S-1-5-21-1000-2000-3000-500"
	)

	if !isTrustedWindowsOwner(userSID, userSID) {
		t.Fatalf("expected current user SID to be trusted")
	}
	if !isTrustedWindowsOwner("S-1-5-18", userSID) || !isTrustedWindowsOwner("SY", userSID) {
		t.Fatalf("expected SYSTEM owner to be trusted")
	}
	// Builtin Administrators (BA / S-1-5-32-544) owner is always trusted (just like SYSTEM).
	if !isTrustedWindowsOwner("BA", userSID) || !isTrustedWindowsOwner("S-1-5-32-544", userSID) {
		t.Fatalf("expected BA / S-1-5-32-544 owner to be accepted for normal user SID")
	}
	// Built-in Local Administrator ("LA") matches ONLY when currentUserSID is S-1-5-21-...-500.
	if !isTrustedWindowsOwner("LA", localAdminSID) {
		t.Fatalf("expected LA to be trusted when current user is built-in Local Administrator (-500)")
	}
	if isTrustedWindowsOwner("LA", userSID) {
		t.Fatalf("expected LA to be rejected for non--500 user")
	}
	if isTrustedWindowsOwner(otherUserSID, userSID) {
		t.Fatalf("expected foreign user SID to be rejected")
	}

	// Private DACL granting FA only to owner, SY, BA is accepted.
	privateSDDL := "O:" + userSID + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + userSID + ")"
	if sddlGrantsNonOwnerWrite(privateSDDL, userSID) {
		t.Fatalf("expected private owner/SY/BA DACL to pass")
	}
	// Windows ConvertSecurityDescriptorToStringSecurityDescriptor abbreviates
	// built-in Local Administrator (RID -500) to "LA" in SDDL output.
	localAdminSDDL := "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LA)"
	if sddlGrantsNonOwnerWrite(localAdminSDDL, localAdminSID) {
		t.Fatalf("expected private DACL with LA (built-in local admin RID -500) to pass for -500 user")
	}
	if !sddlGrantsNonOwnerWrite(localAdminSDDL, userSID) {
		t.Fatalf("expected LA ACE to be rejected for non--500 user")
	}

	// Non-owner write ACE (Everyone / Users / other user SID) must be rejected.
	worldWritable := "O:" + userSID + "D:P(A;OICI;FA;;;" + userSID + ")(A;OICI;FW;;;WD)"
	if !sddlGrantsNonOwnerWrite(worldWritable, userSID) {
		t.Fatalf("expected Everyone write ACE to be rejected")
	}
	usersWritable := "O:" + userSID + "D:P(A;OICI;FA;;;" + userSID + ")(A;OICI;0x1201bf;;;BU)"
	if !sddlGrantsNonOwnerWrite(usersWritable, userSID) {
		t.Fatalf("expected Builtin Users write ACE to be rejected")
	}
	otherUserWritable := "O:" + userSID + "D:P(A;OICI;FA;;;" + userSID + ")(A;OICI;GW;;;" + otherUserSID + ")"
	if !sddlGrantsNonOwnerWrite(otherUserWritable, userSID) {
		t.Fatalf("expected other user SID write ACE to be rejected")
	}
	// Missing / null DACL must fail closed.
	if !sddlGrantsNonOwnerWrite("O:"+userSID+"D:NO_ACCESS_CONTROL", userSID) {
		t.Fatalf("expected NO_ACCESS_CONTROL to fail closed")
	}
	if !sddlGrantsNonOwnerWrite("O:"+userSID, userSID) {
		t.Fatalf("expected missing DACL to fail closed")
	}
}

func setDirSDDLForTest(t *testing.T, dir, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(%q): %v", sddl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("sd.DACL(): %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%s): %v", dir, err)
	}
}

func makePrivateTestDir(t *testing.T, dir string) {
	t.Helper()
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	setDirSDDLForTest(t, dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+tu.User.Sid.String()+")")
}

func makeWorldWritableTestDir(t *testing.T, dir string) {
	t.Helper()
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	setDirSDDLForTest(t, dir, "D:P(A;OICI;FA;;;"+tu.User.Sid.String()+")(A;OICI;FA;;;WD)")
}

func makeWorldWritableTestFile(t *testing.T, path string) {
	t.Helper()
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	setDirSDDLForTest(t, path, "D:P(A;;FA;;;"+tu.User.Sid.String()+")(A;;FA;;;WD)")
}

func shortPathForTest(t *testing.T, path string) string {
	t.Helper()
	in, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(%q): %v", path, err)
	}
	buf := make([]uint16, windows.MAX_PATH)
	n, err := windows.GetShortPathName(in, &buf[0], uint32(len(buf)))
	if err != nil {
		t.Fatalf("GetShortPathName(%q): %v", path, err)
	}
	if int(n) >= len(buf) {
		buf = make([]uint16, n+1)
		n, err = windows.GetShortPathName(in, &buf[0], uint32(len(buf)))
		if err != nil {
			t.Fatalf("GetShortPathName(%q) retry: %v", path, err)
		}
	}
	return windows.UTF16ToString(buf[:n])
}

func TestIsPrivateInstallDirWindowsDACL(t *testing.T) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	userSID := tu.User.Sid.String()

	privDir := filepath.Join(t.TempDir(), "private-native-longdir")
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, privDir)
	if !isPrivateInstallDir(privDir) {
		sd, _ := windows.GetNamedSecurityInfo(privDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
		t.Fatalf("expected private owner-only dir %q to pass isPrivateInstallDir (userSID=%s sddl=%v)", privDir, userSID, sd)
	}

	// Verify 8.3 short-path form of the same private directory also passes.
	shortPrivDir := shortPathForTest(t, privDir)
	if !isPrivateInstallDir(shortPrivDir) {
		t.Fatalf("expected 8.3 short path %q (for %q) to pass isPrivateInstallDir", shortPrivDir, privDir)
	}

	pubDir := filepath.Join(t.TempDir(), "world-writable-native")
	if err := os.MkdirAll(pubDir, 0o700); err != nil {
		t.Fatal(err)
	}
	setDirSDDLForTest(t, pubDir, "D:P(A;OICI;FA;;;"+userSID+")(A;OICI;FA;;;WD)")
	if isPrivateInstallDir(pubDir) {
		t.Fatalf("expected Everyone-writable dir %q to be rejected by isPrivateInstallDir", pubDir)
	}
}
