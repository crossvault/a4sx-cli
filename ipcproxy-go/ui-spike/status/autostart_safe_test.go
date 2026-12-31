package status

import (
	"os"
	"testing"
)

func trustedAlways(string) bool                    { return true }
func existsAlways(string) (os.FileInfo, error)     { return nil, nil }
func goneAlways(string) (os.FileInfo, error)       { return nil, os.ErrNotExist }
func unreadableAlways(string) (os.FileInfo, error) { return nil, os.ErrPermission }

type oneRunEntry struct{ val string }

func (e *oneRunEntry) ReadRunValue(n string) (string, bool, error) {
	return e.val, n == DesktopAutostartID, nil
}
func (e *oneRunEntry) WriteRunValue(_, v string) error { e.val = v; return nil }
func (e *oneRunEntry) ReadStartupApproved(string) ([]byte, bool, error) {
	return nil, false, nil
}

// The old app was deleted and the new one runs from a folder others can change (a new folder directly under C:\\): the
// repair must not enter that path for every sign-in, and the switch shows "off", because nothing is started.
func TestSelfHealLeavesEntryWhenFolderIsNotSafe(t *testing.T) {
	const old = `"C:\old\a4sx-mesh.exe" --hidden`
	const cur = `C:\a4sx\a4sx-mesh.exe`
	e := &oneRunEntry{old}
	asked := ""
	healed, err := healWindowsRunAutostart(e, DesktopAutostartID, cur, goneAlways, func(exe string) bool { asked = exe; return false })
	if err != nil || healed || e.val != old || asked != cur {
		t.Fatalf("unsafe folder: healed=%v entry=%q asked=%q err=%v", healed, e.val, asked, err)
	}
	if healed, err = healWindowsRunAutostart(e, DesktopAutostartID, cur, goneAlways, nil); err != nil || healed || e.val != old {
		t.Fatalf("without a check: healed=%v entry=%q err=%v", healed, e.val, err)
	}
	if on, _, err := readWindowsRunAutostartStatus(e, []string{DesktopAutostartID}, goneAlways); err != nil || on {
		t.Fatalf("entry of a deleted program = (%v, %v), want off", on, err)
	}
	if on, _, _ := readWindowsRunAutostartStatus(e, []string{DesktopAutostartID}, unreadableAlways); !on {
		t.Fatal("a program that can't be looked at must not count as deleted")
	}
	if healed, err = healWindowsRunAutostart(e, DesktopAutostartID, cur, goneAlways, trustedAlways); err != nil || !healed || e.val == old {
		t.Fatalf("safe folder: healed=%v entry=%q err=%v", healed, e.val, err)
	}
}
