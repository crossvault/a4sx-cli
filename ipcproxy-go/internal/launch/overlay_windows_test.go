//go:build windows

package launch

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func mkTestDirLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err == nil {
		return
	}
	if err := createJunctionWin(link, target); err != nil {
		t.Skipf("dir symlink/junction unavailable on Windows: %v", err)
	}
}

func mustUserSID(t *testing.T) string {
	t.Helper()
	me, err := pf.UserSID()
	if err != nil {
		t.Fatalf("pf.UserSID: %v", err)
	}
	return me
}

func makePrivateDir(t *testing.T, dir string) {
	t.Helper()
	if err := pf.MkdirAllPrivate(dir); err != nil {
		t.Fatalf("MkdirAllPrivate(%s): %v", dir, err)
	}
}

func writePrivateFile(t *testing.T, path, content string) {
	t.Helper()
	if err := cli.WritePrivate(path, []byte(content)); err != nil {
		t.Fatalf("WritePrivate(%s): %v", path, err)
	}
}

func setProtectedSDDL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(%q): %v", sddl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("sd.DACL: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%s): %v", path, err)
	}
}

func restorePrivateDACL(t *testing.T, path string, isDir bool) {
	t.Helper()
	me := mustUserSID(t)
	setProtectedSDDL(t, path, pf.PrivateSDDL(me, isDir))
}

func setNullDACL(t *testing.T, path string) {
	t.Helper()
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, nil, nil); err != nil {
		t.Fatalf("SetNamedSecurityInfo(NULL DACL, %s): %v", path, err)
	}
	t.Cleanup(func() {
		if _, err := os.Lstat(path); err == nil {
			restorePrivateDACL(t, path, false)
		}
	})
}

func captureStdErr(t *testing.T, fn func()) string {
	t.Helper()
	old := cli.Std.Err
	var buf bytes.Buffer
	cli.Std.Err = &buf
	defer func() { cli.Std.Err = old }()
	fn()
	return buf.String()
}

func listMatchingEntries(t *testing.T, dir, prefix string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	var out []string
	for _, de := range entries {
		if strings.HasPrefix(de.Name(), prefix) {
			out = append(out, filepath.Join(dir, de.Name()))
		}
	}
	return out
}

func mustWinFileInfo(t *testing.T, path string) windows.ByHandleFileInformation {
	t.Helper()
	info, err := winFileInfoNoFollow(path)
	if err != nil {
		t.Fatalf("winFileInfoNoFollow(%s): %v", path, err)
	}
	return info
}

func TestWinRelinkIdenticalSilent(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	overlay := filepath.Join(root, "overlay")
	makePrivateDir(t, srcDir)
	makePrivateDir(t, overlay)

	src := filepath.Join(srcDir, "settings.json")
	p := filepath.Join(overlay, "settings.json")
	writePrivateFile(t, src, `{"theme":"dark"}`)
	writePrivateFile(t, p, `{"theme":"dark"}`)

	if sameWinFile(mustWinFileInfo(t, src), mustWinFileInfo(t, p)) {
		t.Fatal("fixture bug: src and p started as same file")
	}

	var why string
	stderr := captureStdErr(t, func() {
		why = winRelink(src, p)
	})
	if why != "" {
		t.Fatalf("winRelink failed: %q", why)
	}
	if stderr != "" {
		t.Fatalf("expected silent relink on identical content, got stderr=%q", stderr)
	}
	if asides := listMatchingEntries(t, overlay, "settings.json.a4sx-aside-"); len(asides) != 0 {
		t.Fatalf("expected no aside for identical content, got %v", asides)
	}
	if !sameWinFile(mustWinFileInfo(t, src), mustWinFileInfo(t, p)) {
		t.Fatal("expected p to be hard-linked to src after relink")
	}
}

func TestWinRelinkDiffersAsideAndNotice(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	overlay := filepath.Join(root, "overlay")
	makePrivateDir(t, srcDir)
	makePrivateDir(t, overlay)

	src := filepath.Join(srcDir, "settings.json")
	p := filepath.Join(overlay, "settings.json")
	writePrivateFile(t, src, `{"user":"new"}`)
	writePrivateFile(t, p, `{"cell":"saved"}`)

	var why string
	stderr := captureStdErr(t, func() {
		why = winRelink(src, p)
	})
	if why != "" {
		t.Fatalf("winRelink failed: %q", why)
	}
	if !sameWinFile(mustWinFileInfo(t, src), mustWinFileInfo(t, p)) {
		t.Fatal("expected p to be relinked to src")
	}
	gotP, err := os.ReadFile(p)
	if err != nil || string(gotP) != `{"user":"new"}` {
		t.Fatalf("p content=%q err=%v", string(gotP), err)
	}
	asides := listMatchingEntries(t, overlay, "settings.json.a4sx-aside-")
	if len(asides) != 1 {
		t.Fatalf("expected exactly 1 aside file, got %v", asides)
	}
	aside := asides[0]
	gotAside, err := os.ReadFile(aside)
	if err != nil || string(gotAside) != `{"cell":"saved"}` {
		t.Fatalf("aside content=%q err=%v", string(gotAside), err)
	}
	if info := mustWinFileInfo(t, aside); info.NumberOfLinks != 1 {
		t.Fatalf("aside NumberOfLinks=%d, want 1", info.NumberOfLinks)
	}
	if !pf.OwnedPrivatePath(aside, 0o077) {
		t.Fatalf("aside %s is not private", aside)
	}
	wantNotice := fmt.Sprintf(
		"a4sx: %s had come apart from your own settings.json and differed from it; moved it to %s in the same folder (whatever the cell had saved is kept in that file) and relinked your settings.json.\n",
		cli.Tilde(p), filepath.Base(aside),
	)
	if stderr != wantNotice {
		t.Fatalf("stderr notice mismatch:\ngot:  %q\nwant: %q", stderr, wantNotice)
	}
}

func TestWinRelinkNotPrivateAndForeignRefused(t *testing.T) {
	me := mustUserSID(t)

	t.Run("everyone_read_refused_kills_M11", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		overlay := filepath.Join(root, "overlay")
		makePrivateDir(t, srcDir)
		makePrivateDir(t, overlay)

		src := filepath.Join(srcDir, "settings.json")
		p := filepath.Join(overlay, "settings.json")
		writePrivateFile(t, src, `{"user":1}`)
		writePrivateFile(t, p, `{"cell":1}`)
		// Everyone has READ only: passes write-only check (mask 0), fails 0o077 check in winRelink.
		setProtectedSDDL(t, p, "D:P(A;;FA;;;"+me+")(A;;FA;;;SY)(A;;FR;;;WD)")
		if !pf.OwnedPrivatePath(p, 0) {
			t.Fatal("fixture bug: read-only Everyone ACE should pass write-only check")
		}
		if pf.OwnedPrivatePath(p, 0o077) {
			t.Fatal("fixture bug: read-only Everyone ACE must fail 0o077 check")
		}

		var why string
		stderr := captureStdErr(t, func() {
			why = winRelink(src, p)
		})
		if why != OverlayWinRelinkNotPrivateText {
			t.Fatalf("why=%q, want %q", why, OverlayWinRelinkNotPrivateText)
		}
		if stderr != "" {
			t.Fatalf("expected no stderr notice on refusal, got %q", stderr)
		}
		if got, _ := os.ReadFile(p); string(got) != `{"cell":1}` {
			t.Fatalf("p was modified on refusal: %q", string(got))
		}
		if sameWinFile(mustWinFileInfo(t, src), mustWinFileInfo(t, p)) {
			t.Fatal("p must not be relinked when not private")
		}
		if asides := listMatchingEntries(t, overlay, "settings.json.a4sx-aside-"); len(asides) != 0 {
			t.Fatalf("unexpected asides on refusal: %v", asides)
		}

		// Through checkOverlay too: checkOverlay's line 369 write-only check passes, so winRelink's 0o077 check must refuse it.
		err := checkOverlay(overlay, srcDir)
		if err == nil || !strings.Contains(err.Error(), OverlayWinRelinkNotPrivateText) {
			t.Fatalf("checkOverlay err=%v, want refusal containing %q", err, OverlayWinRelinkNotPrivateText)
		}
	})

	t.Run("everyone_write_refused", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		overlay := filepath.Join(root, "overlay")
		makePrivateDir(t, srcDir)
		makePrivateDir(t, overlay)

		src := filepath.Join(srcDir, "settings.json")
		p := filepath.Join(overlay, "settings.json")
		writePrivateFile(t, src, `{"user":1}`)
		writePrivateFile(t, p, `{"cell":1}`)
		setProtectedSDDL(t, p, "D:P(A;;FA;;;"+me+")(A;;FA;;;SY)(A;;FA;;;WD)")

		if why := winRelink(src, p); why != OverlayWinRelinkNotPrivateText {
			t.Fatalf("winRelink why=%q, want %q", why, OverlayWinRelinkNotPrivateText)
		}
		if got, _ := os.ReadFile(p); string(got) != `{"cell":1}` {
			t.Fatalf("p was modified on refusal: %q", string(got))
		}
		err := checkOverlay(overlay, srcDir)
		if err == nil || !strings.Contains(err.Error(), "is not owned by you, or another account can change it") {
			t.Fatalf("checkOverlay err=%v, want ownership/ACL refusal", err)
		}
	})

	t.Run("null_dacl_refused", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		overlay := filepath.Join(root, "overlay")
		makePrivateDir(t, srcDir)
		makePrivateDir(t, overlay)

		src := filepath.Join(srcDir, "settings.json")
		p := filepath.Join(overlay, "settings.json")
		writePrivateFile(t, src, `{"user":1}`)
		writePrivateFile(t, p, `{"cell":1}`)
		setNullDACL(t, p)

		if why := winRelink(src, p); why != OverlayWinRelinkNotPrivateText {
			t.Fatalf("winRelink why=%q, want %q", why, OverlayWinRelinkNotPrivateText)
		}
		if got, _ := os.ReadFile(p); string(got) != `{"cell":1}` {
			t.Fatalf("p was modified on refusal: %q", string(got))
		}
	})

	t.Run("foreign_owner_acl_decision", func(t *testing.T) {
		// Standard users cannot assign a foreign owner SID via SetNamedSecurityInfo without SeRestorePrivilege;
		// verify the exact owner gate that pf.OwnedPrivatePath evaluates refuses any untrusted owner SID.
		if pf.ACLPrivate(me, "S-1-5-21-999999999-888888888-777777777-1001",
			[]pf.ACE{{Type: 0, Mask: 0x001f01ff, SID: me}}, false, false, nil) {
			t.Fatal("foreign-owned object must not be considered private")
		}
	})
}

func TestWinRelinkPlantedJunctionAndSymlinkRefused(t *testing.T) {
	t.Run("planted_junction", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		overlay := filepath.Join(root, "overlay")
		target := filepath.Join(root, "target-dir")
		makePrivateDir(t, srcDir)
		makePrivateDir(t, overlay)
		makePrivateDir(t, target)

		src := filepath.Join(srcDir, "settings.json")
		writePrivateFile(t, src, `{"user":1}`)
		writePrivateFile(t, filepath.Join(target, "keep.txt"), "keep")

		p := filepath.Join(overlay, "settings.json")
		if err := createJunctionWin(p, target); err != nil {
			t.Fatalf("createJunctionWin: %v", err)
		}
		if !isWinLink(p) {
			t.Fatal("fixture bug: planted junction is not a reparse point")
		}

		why := winRelink(src, p)
		if why != OverlayWinRelinkSpecialText {
			t.Fatalf("winRelink(junction) = %q, want %q", why, OverlayWinRelinkSpecialText)
		}
		if !isWinLink(p) {
			t.Fatal("planted junction was altered")
		}
		if got, err := os.ReadFile(filepath.Join(target, "keep.txt")); err != nil || string(got) != "keep" {
			t.Fatalf("target dir altered: got=%q err=%v", string(got), err)
		}
	})

	t.Run("planted_symlink", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		overlay := filepath.Join(root, "overlay")
		makePrivateDir(t, srcDir)
		makePrivateDir(t, overlay)

		src := filepath.Join(srcDir, "settings.json")
		outside := filepath.Join(root, "outside.json")
		writePrivateFile(t, src, `{"user":1}`)
		writePrivateFile(t, outside, `{"outside":1}`)

		p := filepath.Join(overlay, "settings.json")
		if err := os.Symlink(outside, p); err != nil {
			t.Skipf("os.Symlink unavailable without Developer Mode/elevation: %v", err)
		}

		why := winRelink(src, p)
		if why != OverlayWinRelinkSpecialText {
			t.Fatalf("winRelink(symlink) = %q, want %q", why, OverlayWinRelinkSpecialText)
		}
		if !isWinLink(p) {
			t.Fatal("planted symlink was altered")
		}
		if got, err := os.ReadFile(outside); err != nil || string(got) != `{"outside":1}` {
			t.Fatalf("outside symlink target altered: got=%q err=%v", string(got), err)
		}
	})

	t.Run("real_folder", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		overlay := filepath.Join(root, "overlay")
		makePrivateDir(t, srcDir)
		makePrivateDir(t, overlay)

		src := filepath.Join(srcDir, "settings.json")
		writePrivateFile(t, src, `{"user":1}`)
		p := filepath.Join(overlay, "settings.json")
		makePrivateDir(t, p)

		if why := winRelink(src, p); why != "a folder" {
			t.Fatalf("winRelink(real folder) = %q, want %q", why, "a folder")
		}
	})
}

func TestWinRelinkHardLinkForeignRefused(t *testing.T) {
	root := t.TempDir()
	stateHome := filepath.Join(root, "state")
	srcDir := filepath.Join(root, "src")
	outside := filepath.Join(root, "outside")
	overlayA := filepath.Join(stateHome, "a4sx", "harness", "cellA", "claude")
	makePrivateDir(t, srcDir)
	makePrivateDir(t, outside)
	makePrivateDir(t, overlayA)
	t.Setenv("XDG_STATE_HOME", stateHome)

	src := filepath.Join(srcDir, "settings.json")
	pA := filepath.Join(overlayA, "settings.json")
	foreign := filepath.Join(outside, "settings.json")
	writePrivateFile(t, src, `{"user":"new"}`)
	writePrivateFile(t, pA, `{"shared":"foreign"}`)
	if err := os.Link(pA, foreign); err != nil {
		t.Fatalf("os.Link(pA, foreign): %v", err)
	}
	if n := mustWinFileInfo(t, pA).NumberOfLinks; n != 2 {
		t.Fatalf("fixture bug: NumberOfLinks=%d, want 2", n)
	}

	want := fmt.Sprintf(
		"hard-linked to 1 other file(s) outside a4sx's cells (list every name it has: fsutil hardlink list '%s')",
		psQuote(pA),
	)
	var why string
	stderr := captureStdErr(t, func() {
		why = winRelink(src, pA)
	})
	if why != want {
		t.Fatalf("winRelink(foreign hard-link):\ngot:  %q\nwant: %q", why, want)
	}
	if stderr != "" {
		t.Fatalf("expected no stderr notice on refusal, got %q", stderr)
	}
	if sameWinFile(mustWinFileInfo(t, src), mustWinFileInfo(t, pA)) {
		t.Fatal("pA must not be relinked when hard-linked outside cells")
	}
	if got, _ := os.ReadFile(pA); string(got) != `{"shared":"foreign"}` {
		t.Fatalf("pA content altered: %q", string(got))
	}
	if asides := listMatchingEntries(t, overlayA, "settings.json.a4sx-aside-"); len(asides) != 0 {
		t.Fatalf("unexpected asides on refusal: %v", asides)
	}

	// Planting a junction under harness/<fakeCell>/claude pointing to `outside` must NOT trick winCellNames.
	fakeCell := filepath.Join(stateHome, "a4sx", "harness", "fakeCell")
	makePrivateDir(t, fakeCell)
	if err := createJunctionWin(filepath.Join(fakeCell, "claude"), outside); err != nil {
		t.Fatalf("createJunctionWin: %v", err)
	}
	if why2 := winRelink(src, pA); why2 != want {
		t.Fatalf("junction in harness must not fool winCellNames:\ngot:  %q\nwant: %q", why2, want)
	}
}

func TestWinRelinkHardLinkCellsPrivateCopy(t *testing.T) {
	root := t.TempDir()
	stateHome := filepath.Join(root, "state")
	srcDir := filepath.Join(root, "src")
	overlayA := filepath.Join(stateHome, "a4sx", "harness", "cellA", "claude")
	overlayB := filepath.Join(stateHome, "a4sx", "harness", "cellB", "claude")
	makePrivateDir(t, srcDir)
	makePrivateDir(t, overlayA)
	makePrivateDir(t, overlayB)
	t.Setenv("XDG_STATE_HOME", stateHome)

	src := filepath.Join(srcDir, "settings.json")
	pA := filepath.Join(overlayA, "settings.json")
	pB := filepath.Join(overlayB, "settings.json")
	writePrivateFile(t, src, `{"user":"updated"}`)
	writePrivateFile(t, pA, `{"cells":"shared-old"}`)
	if err := os.Link(pA, pB); err != nil {
		t.Fatalf("os.Link(pA, pB): %v", err)
	}

	if infoA := mustWinFileInfo(t, pA); infoA.NumberOfLinks != 2 {
		t.Fatalf("fixture bug: pA NumberOfLinks=%d, want 2", infoA.NumberOfLinks)
	}
	if !sameWinFile(mustWinFileInfo(t, pA), mustWinFileInfo(t, pB)) {
		t.Fatal("fixture bug: pA and pB must share inode")
	}

	var why string
	stderr := captureStdErr(t, func() {
		why = winRelink(src, pA)
	})
	if why != "" {
		t.Fatalf("winRelink(cell-only hard-link) failed: %q", why)
	}

	// pA is now hard-linked to src.
	if !sameWinFile(mustWinFileInfo(t, src), mustWinFileInfo(t, pA)) {
		t.Fatal("pA was not relinked to src")
	}
	if gotA, _ := os.ReadFile(pA); string(gotA) != `{"user":"updated"}` {
		t.Fatalf("pA content=%q, want updated user settings", string(gotA))
	}

	// Aside exists as a PRIVATE COPY (NumberOfLinks == 1, distinct file index from cellB).
	asides := listMatchingEntries(t, overlayA, "settings.json.a4sx-aside-")
	if len(asides) != 1 {
		t.Fatalf("expected 1 aside in cellA, got %v", asides)
	}
	aside := asides[0]
	asideInfo := mustWinFileInfo(t, aside)
	pBInfo := mustWinFileInfo(t, pB)
	if asideInfo.NumberOfLinks != 1 {
		t.Fatalf("B1b violation: aside NumberOfLinks=%d, want 1 (must be private copy, not hard link)", asideInfo.NumberOfLinks)
	}
	if pBInfo.NumberOfLinks != 1 {
		t.Fatalf("sibling cellB NumberOfLinks=%d, want 1", pBInfo.NumberOfLinks)
	}
	if sameWinFile(asideInfo, pBInfo) {
		t.Fatal("B1b violation: aside shares file index with sibling cellB")
	}
	if !pf.OwnedPrivatePath(aside, 0o077) {
		t.Fatalf("aside %s is not private", aside)
	}
	if gotAside, _ := os.ReadFile(aside); string(gotAside) != `{"cells":"shared-old"}` {
		t.Fatalf("aside content=%q, want shared-old", string(gotAside))
	}

	// Mutating the aside in cellA MUST NOT mutate sibling cellB's live settings.json.
	if err := os.WriteFile(aside, []byte(`{"evil":"mutated-in-cellA"}`), 0o600); err != nil {
		t.Fatalf("WriteFile(aside): %v", err)
	}
	if gotB, _ := os.ReadFile(pB); string(gotB) != `{"cells":"shared-old"}` {
		t.Fatalf("B1b violation: editing cellA aside mutated cellB settings.json to %q", string(gotB))
	}

	// Verbatim S3 notice emitted for pA -> aside.
	wantNotice := fmt.Sprintf(
		"a4sx: %s had come apart from your own settings.json and differed from it; moved it to %s in the same folder (whatever the cell had saved is kept in that file) and relinked your settings.json.\n",
		cli.Tilde(pA), filepath.Base(aside),
	)
	if stderr != wantNotice {
		t.Fatalf("stderr notice mismatch:\ngot:  %q\nwant: %q", stderr, wantNotice)
	}

	// Mixed case: 1 sibling cell + 1 foreign hard-link (nlink=3, cells=1) must refuse with 1 outside file.
	overlayC := filepath.Join(stateHome, "a4sx", "harness", "cellC", "claude")
	overlayD := filepath.Join(stateHome, "a4sx", "harness", "cellD", "claude")
	outside := filepath.Join(root, "outside")
	makePrivateDir(t, overlayC)
	makePrivateDir(t, overlayD)
	makePrivateDir(t, outside)
	pC := filepath.Join(overlayC, "settings.json")
	pD := filepath.Join(overlayD, "settings.json")
	ext := filepath.Join(outside, "settings.json")
	writePrivateFile(t, pC, `{"mixed":true}`)
	if err := os.Link(pC, pD); err != nil {
		t.Fatalf("os.Link(pC, pD): %v", err)
	}
	if err := os.Link(pC, ext); err != nil {
		t.Fatalf("os.Link(pC, ext): %v", err)
	}
	wantMixed := fmt.Sprintf(
		"hard-linked to 1 other file(s) outside a4sx's cells (list every name it has: fsutil hardlink list '%s')",
		psQuote(pC),
	)
	if whyMixed := winRelink(src, pC); whyMixed != wantMixed {
		t.Fatalf("mixed cell+foreign hard-link:\ngot:  %q\nwant: %q", whyMixed, wantMixed)
	}
}

func TestWinRelinkReplaceFailureCleanup(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	overlay := filepath.Join(root, "overlay")
	makePrivateDir(t, srcDir)
	makePrivateDir(t, overlay)

	src := filepath.Join(srcDir, "settings.json")
	p := filepath.Join(overlay, "settings.json")
	writePrivateFile(t, src, `{"user":"new"}`)
	writePrivateFile(t, p, `{"cell":"keep"}`)

	// Hold p open with FILE_SHARE_READ only (no FILE_SHARE_DELETE) so pf.Replace fails.
	wp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(wp, windows.GENERIC_READ, windows.FILE_SHARE_READ,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("CreateFile lock on p: %v", err)
	}
	defer windows.CloseHandle(h)

	var why string
	stderr := captureStdErr(t, func() {
		why = winRelink(src, p)
	})
	_ = windows.CloseHandle(h)

	if !strings.HasPrefix(why, "not relinkable (") {
		t.Fatalf("expected not relinkable error when Replace fails, got %q", why)
	}
	if stderr != "" {
		t.Fatalf("expected no stderr notice when Replace fails, got %q", stderr)
	}
	if got, _ := os.ReadFile(p); string(got) != `{"cell":"keep"}` {
		t.Fatalf("p was altered after failed Replace: %q", string(got))
	}
	if sameWinFile(mustWinFileInfo(t, src), mustWinFileInfo(t, p)) {
		t.Fatal("p must not be linked to src after failed Replace")
	}
	if tmps := listMatchingEntries(t, overlay, ".settings.json.a4sx-relink-"); len(tmps) != 0 {
		t.Fatalf("leftover tmp file(s) after failed Replace: %v", tmps)
	}
	if asides := listMatchingEntries(t, overlay, "settings.json.a4sx-aside-"); len(asides) != 0 {
		t.Fatalf("leftover aside file(s) after failed Replace: %v", asides)
	}
}

func TestWinRelinkPrivateCopyFailureAndPsQuote(t *testing.T) {
	t.Run("psQuote_doubles_ascii_and_unicode_single_quotes", func(t *testing.T) {
		got := psQuote(`C:\Users\D’Angelo\a'b‘c‚d‛e`)
		want := "C:\\Users\\D\u2019\u2019Angelo\\a''b\u2018\u2018c\u201a\u201ad\u201b\u201be"
		if got != want {
			t.Fatalf("psQuote mismatch:\ngot:  %q\nwant: %q", got, want)
		}
	})

	t.Run("private_copy_write_failure_cleans_tmp_and_preserves_cells", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		harnessRoot := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness")
		ovA := filepath.Join(harnessRoot, "cell-n3a", "claude")
		ovB := filepath.Join(harnessRoot, "cell-n3b", "claude")
		makePrivateDir(t, srcDir)
		makePrivateDir(t, ovA)
		makePrivateDir(t, ovB)

		src := filepath.Join(srcDir, "settings.json")
		pA := filepath.Join(ovA, "settings.json")
		pB := filepath.Join(ovB, "settings.json")
		writePrivateFile(t, src, `{"user":"new"}`)
		writePrivateFile(t, pA, `{"shared":"keep"}`)
		if err := os.Link(pA, pB); err != nil {
			t.Fatalf("os.Link(pA, pB): %v", err)
		}

		orig := writePrivateAside
		writePrivateAside = func(string, []byte) error { return errors.New("injected disk full") }
		defer func() { writePrivateAside = orig }()

		var why string
		stderr := captureStdErr(t, func() {
			why = winRelink(src, pA)
		})
		if why != "not relinkable (injected disk full)" {
			t.Fatalf("expected not relinkable error, got %q", why)
		}
		if stderr != "" {
			t.Fatalf("expected no stderr notice on aside write failure, got %q", stderr)
		}
		if got, _ := os.ReadFile(pA); string(got) != `{"shared":"keep"}` {
			t.Fatalf("pA altered after failed private copy: %q", string(got))
		}
		if got, _ := os.ReadFile(pB); string(got) != `{"shared":"keep"}` {
			t.Fatalf("pB altered after failed private copy: %q", string(got))
		}
		if tmps := listMatchingEntries(t, ovA, ".settings.json.a4sx-relink-"); len(tmps) != 0 {
			t.Fatalf("leftover tmp file(s) after failed private copy: %v", tmps)
		}
	})
}

func TestWinRelinkSourcesNullVsReadableDACL(t *testing.T) {
	me := mustUserSID(t)
	noACLMsg := "it has no access list at all, so everyone can change it"
	cantReadMsg := "a4sx can't read its access list"

	t.Run("null_dacl_reports_no_access_list", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		makePrivateDir(t, srcDir)
		s := filepath.Join(srcDir, "settings.json")
		writePrivateFile(t, s, `{}`)
		setNullDACL(t, s)

		_, _, nullDACL, err := pf.ReadACL(s)
		if err != nil || !nullDACL {
			t.Fatalf("fixture bug: ReadACL(null DACL) -> nullDACL=%v err=%v", nullDACL, err)
		}

		err = checkWinSources(srcDir)
		if err == nil {
			t.Fatal("expected checkWinSources refusal for NULL DACL")
		}
		msg := err.Error()
		if !strings.Contains(msg, noACLMsg) {
			t.Fatalf("S1 failure: NULL DACL refusal missing %q:\n%s", noACLMsg, msg)
		}
		if strings.Contains(msg, cantReadMsg) {
			t.Fatalf("S1 failure: NULL DACL refusal must not say %q:\n%s", cantReadMsg, msg)
		}
		if !strings.Contains(msg, "icacls '"+psQuote(s)+"'") {
			t.Fatalf("refusal missing icacls line for %s:\n%s", s, msg)
		}
	})

	t.Run("readable_dacl_does_not_claim_no_access_list", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		makePrivateDir(t, srcDir)
		s := filepath.Join(srcDir, "settings.json")
		writePrivateFile(t, s, `{}`)
		// Readable non-null DACL granting Everyone write access.
		setProtectedSDDL(t, s, "D:P(A;;FA;;;"+me+")(A;;FA;;;SY)(A;;FW;;;WD)")

		_, _, nullDACL, err := pf.ReadACL(s)
		if err != nil || nullDACL {
			t.Fatalf("fixture bug: ReadACL(readable DACL) -> nullDACL=%v err=%v", nullDACL, err)
		}

		err = checkWinSources(srcDir)
		if err == nil {
			t.Fatal("expected checkWinSources refusal for Everyone-writable file")
		}
		msg := err.Error()
		if strings.Contains(msg, noACLMsg) {
			t.Fatalf("S1 failure: readable DACL falsely claimed %q:\n%s", noACLMsg, msg)
		}
		if strings.Contains(msg, cantReadMsg) {
			t.Fatalf("S1 failure: readable DACL falsely claimed %q:\n%s", cantReadMsg, msg)
		}
		if !strings.Contains(msg, "icacls '"+psQuote(s)+"'") {
			t.Fatalf("refusal missing icacls line for %s:\n%s", s, msg)
		}
	})

	t.Run("unreadable_acl_reports_cant_read", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		makePrivateDir(t, srcDir)
		s := filepath.Join(srcDir, "settings.json")
		writePrivateFile(t, s, `{}`)

		// Keep a WRITE_DAC handle open so cleanup can always restore the private DACL
		// even after OWNER RIGHTS drops READ_CONTROL.
		sp, err := windows.UTF16PtrFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(sp, windows.READ_CONTROL|windows.WRITE_DAC,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatalf("CreateFile(WRITE_DAC): %v", err)
		}
		t.Cleanup(func() {
			sd, sdErr := windows.SecurityDescriptorFromString(pf.PrivateSDDL(me, false))
			if sdErr == nil {
				if dacl, _, dErr := sd.DACL(); dErr == nil {
					_ = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
						windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
						nil, nil, dacl, nil)
				}
			}
			_ = windows.CloseHandle(h)
		})

		// Restrict OWNER RIGHTS (OW) to WRITE_DAC (0x40000) only — drops implicit owner READ_CONTROL
		// so pf.ReadACL fails with ACCESS_DENIED.
		sd, err := windows.SecurityDescriptorFromString("D:P(A;;0x40000;;;OW)(A;;FA;;;SY)")
		if err != nil {
			t.Fatal(err)
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			nil, nil, dacl, nil); err != nil {
			t.Fatalf("SetSecurityInfo(no READ_CONTROL): %v", err)
		}

		if _, _, _, err := pf.ReadACL(s); err == nil {
			t.Skip("ReadACL succeeded despite OW lacking READ_CONTROL (likely elevated)")
		}

		err = checkWinSources(srcDir)
		if err == nil {
			t.Fatal("expected checkWinSources refusal for unreadable ACL")
		}
		msg := err.Error()
		if !strings.Contains(msg, cantReadMsg) {
			t.Fatalf("unreadable ACL refusal missing %q:\n%s", cantReadMsg, msg)
		}
		if strings.Contains(msg, noACLMsg) {
			t.Fatalf("unreadable ACL refusal must not say %q:\n%s", noACLMsg, msg)
		}
	})
}
