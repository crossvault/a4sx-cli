//go:build windows

package cli

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func createJunction(t *testing.T, link, target string) {
	t.Helper()
	cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", link, target)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mklink /J %q %q failed: %v: %s", link, target, err, bytes.TrimSpace(out))
	}
	t.Cleanup(func() { _ = os.Remove(link) })
}

func assertNoTmpLeftovers(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("leftover temp file in %q: %s", dir, e.Name())
		}
	}
}

func TestPrivatePathsWin_SpecialNamesRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		dir  string
		file string
		body string
	}{
		{"spaces", "dir with spaces", "my secret file.json", `{"k": "spaces"}`},
		{"apostrophe", "O'Connor's dir", "O'Connor.key", "apostrophe-payload"},
		{"umlaut_unicode", "Jörg Müller", "schlüssel-äöü.json", `{"owner": "Jörg Müller"}`},
		{"cjk_unicode", "田中太郎", "設定ファイル.json", `{"owner": "田中太郎"}`},
		{"combined", "O'Connor & Jörg 田中", "data '1' ü 鍵.json", "ok-ü-鍵"},
	}

	root := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(root, tc.dir)
			if err := EnsurePrivateDir(dir, root); err != nil {
				t.Fatalf("EnsurePrivateDir(%q): %v", dir, err)
			}
			p := filepath.Join(dir, tc.file)
			if err := WritePrivate(p, []byte(tc.body)); err != nil {
				t.Fatalf("WritePrivate(%q): %v", p, err)
			}
			assertNoTmpLeftovers(t, dir)

			if !PrivateFileOK(p) {
				t.Fatalf("PrivateFileOK(%q) = false, want true", p)
			}
			if !pf.OwnedPrivatePath(p, 0o077) {
				t.Fatalf("OwnedPrivatePath(%q, 0o077) = false, want true", p)
			}
			got, err := ReadSmall(p)
			if err != nil {
				t.Fatalf("ReadSmall(%q): %v", p, err)
			}
			if got != tc.body {
				t.Fatalf("ReadSmall(%q) = %q, want %q", p, got, tc.body)
			}
		})
	}
}

func TestPrivatePathsWin_AtomicOverwritePreservesDACLAndNoTmp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "O'Connor Jörg")
	if err := EnsurePrivateDir(dir, filepath.Dir(dir)); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "state.json")

	if err := WritePrivate(p, []byte(`{"v": 1}`)); err != nil {
		t.Fatalf("initial WritePrivate: %v", err)
	}
	if !PrivateFileOK(p) || !pf.OwnedPrivatePath(p, 0o077) {
		t.Fatalf("initial file is not user-private")
	}

	// Overwrite with new content (including multi-byte Unicode).
	want := `{"v": 2, "who": "田中太郎"}`
	if err := WritePrivate(p, []byte(want)); err != nil {
		t.Fatalf("overwrite WritePrivate: %v", err)
	}
	assertNoTmpLeftovers(t, dir)
	if !PrivateFileOK(p) || !pf.OwnedPrivatePath(p, 0o077) {
		t.Fatalf("overwritten file lost user-private DACL")
	}
	got, err := ReadSmall(p)
	if err != nil {
		t.Fatalf("ReadSmall after overwrite: %v", err)
	}
	if got != want {
		t.Fatalf("ReadSmall = %q, want %q", got, want)
	}

	// Overwriting an existing file that had a wider DACL replaces it with a private DACL.
	wide := filepath.Join(dir, "wide.json")
	if err := os.WriteFile(wide, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	grantWorldRead(t, wide)
	if pf.OwnedPrivatePath(wide, 0o077) {
		t.Fatalf("setup failed: wide file unexpectedly looks strictly private")
	}
	if err := WritePrivate(wide, []byte("new")); err != nil {
		t.Fatalf("WritePrivate over wide file: %v", err)
	}
	assertNoTmpLeftovers(t, dir)
	if !PrivateFileOK(wide) || !pf.OwnedPrivatePath(wide, 0o077) {
		t.Fatalf("WritePrivate over wide file did not produce a strictly private DACL")
	}
	if got, err := ReadSmall(wide); err != nil || got != "new" {
		t.Fatalf("ReadSmall(wide) = %q, %v; want %q, nil", got, err, "new")
	}
}

func grantWorldRead(t *testing.T, path string) {
	t.Helper()
	me, err := pf.UserSID()
	if err != nil {
		t.Fatalf("UserSID: %v", err)
	}
	// Protected DACL granting full control to us + SYSTEM and read to Everyone (WD).
	sddl := "D:P(A;;FA;;;" + me + ")(A;;FA;;;SY)(A;;FR;;;WD)"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("sd.DACL: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%q): %v", path, err)
	}
}

func TestPrivatePathsWin_OversizedAndInvalidUTF8Rejected(t *testing.T) {
	dir := t.TempDir()

	oversized := filepath.Join(dir, "too-big.json")
	f, err := os.Create(oversized)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(meshFlowsMaxLen + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSmall(oversized); err == nil {
		t.Fatalf("ReadSmall accepted oversized file (%d bytes)", meshFlowsMaxLen+1)
	} else if !strings.Contains(err.Error(), "too large") {
		t.Errorf("ReadSmall oversized error = %q, want substring %q", err.Error(), "too large")
	}

	badUTF8 := filepath.Join(dir, "bad-utf8.json")
	if err := os.WriteFile(badUTF8, []byte{0xff, 0xfe, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSmall(badUTF8); err == nil {
		t.Fatalf("ReadSmall accepted invalid UTF-8")
	} else if !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("ReadSmall bad UTF-8 error = %q, want substring %q", err.Error(), "UTF-8")
	}
}

func TestPrivatePathsWin_DirectoryWhereFileExpectedFailsClosed(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "a-dir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	if PrivateFileOK(dir) {
		t.Errorf("PrivateFileOK(dir) = true, want false")
	}
	if _, err := ReadSmall(dir); err == nil {
		t.Errorf("ReadSmall(dir) succeeded, want error")
	}
	if f, err := CreatePrivateFile(dir); err == nil {
		f.Close()
		t.Errorf("CreatePrivateFile(dir) succeeded, want error")
	}
	if err := WritePrivate(dir, []byte("payload")); err == nil {
		t.Errorf("WritePrivate(dir) succeeded, want error")
	}
	assertNoTmpLeftovers(t, parent)
}

func TestPrivatePathsWin_CreatePrivateFileExclusive(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "exclusive.key")
	f, err := CreatePrivateFile(p)
	if err != nil {
		t.Fatalf("first CreatePrivateFile: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if !PrivateFileOK(p) || !pf.OwnedPrivatePath(p, 0o077) {
		t.Fatalf("CreatePrivateFile did not create a user-private file")
	}
	if f2, err := CreatePrivateFile(p); err == nil {
		f2.Close()
		t.Fatalf("second CreatePrivateFile succeeded, want os.ErrExist")
	} else if !errors.Is(err, os.ErrExist) {
		t.Fatalf("second CreatePrivateFile err = %v, want os.ErrExist", err)
	}
}

func TestPrivatePathsWin_JunctionRefused(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "base")
	target := filepath.Join(root, "target")
	if err := EnsurePrivateDir(base, root); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(target, root); err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(target, "secret.txt")
	if err := WritePrivate(targetFile, []byte("target-secret")); err != nil {
		t.Fatal(err)
	}

	junc := filepath.Join(base, "junc")
	createJunction(t, junc, target)

	fi, err := os.Lstat(junc)
	if err != nil {
		t.Fatalf("Lstat(junc): %v", err)
	}
	t.Logf("Lstat(junc): mode=%v isDir=%v isRegular=%v", fi.Mode(), fi.IsDir(), fi.Mode().IsRegular())

	if PrivateFileOK(junc) {
		t.Errorf("PrivateFileOK(junc) = true, want false")
	}
	if _, err := ReadSmall(junc); err == nil {
		t.Errorf("ReadSmall(junc) succeeded, want error")
	}
	if err := EnsurePrivateDir(junc, base); err == nil {
		t.Errorf("EnsurePrivateDir(junc, base) succeeded, want refusal")
	}
	sub := filepath.Join(junc, "nested")
	if err := EnsurePrivateDir(sub, base); err == nil {
		t.Errorf("EnsurePrivateDir(junc/nested, base) succeeded, want refusal")
	}
	if _, err := os.Stat(filepath.Join(target, "nested")); err == nil {
		t.Errorf("EnsurePrivateDir created directory inside junction target")
	}
}

func TestPrivatePathsWin_EnsurePrivateDirRefusesWideAndOutside(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "base")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}

	// Same path as base is accepted.
	if err := EnsurePrivateDir(base, base); err != nil {
		t.Errorf("EnsurePrivateDir(base, base) = %v, want nil", err)
	}

	// Path outside base (both rel==".." and rel=="..\\outside") is refused.
	if err := EnsurePrivateDir(root, base); err == nil {
		t.Errorf("EnsurePrivateDir(root, base) succeeded, want refusal")
	}
	outside := filepath.Join(root, "outside")
	if err := EnsurePrivateDir(outside, base); err == nil {
		t.Errorf("EnsurePrivateDir(outside, base) succeeded, want refusal")
	}

	// Existing child with wide read ACE is refused (never silently repaired in cli.EnsurePrivateDir).
	wide := filepath.Join(base, "wide-dir")
	if err := os.Mkdir(wide, 0o700); err != nil {
		t.Fatal(err)
	}
	grantWorldRead(t, wide)
	if err := EnsurePrivateDir(wide, base); err == nil {
		t.Errorf("EnsurePrivateDir(wide, base) succeeded, want refusal")
	}

	// Sibling below base whose name starts with ".." (e.g. "..cache") is still below base.
	dotdotName := filepath.Join(base, "..cache")
	if err := EnsurePrivateDir(dotdotName, base); err != nil {
		t.Errorf("EnsurePrivateDir(%q, %q) = %v, want nil", dotdotName, base, err)
	}
}

func TestPrivatePathsWin_StateAndConfigEnvResolution(t *testing.T) {
	cases := []struct {
		name     string
		xdgState string
		xdgCfg   string
		localApp string
		userProf string
		homeDrv  string
		homePath string
		wantSt   string
		wantCfg  string
	}{
		{
			name:     "xdg_state_home_custom_unicode",
			xdgState: `C:\Users\Jörg Müller\O'Connor state`,
			localApp: `C:\Fallback\Local`,
			userProf: `C:\Users\Profile`,
			wantSt:   filepath.Join(`C:\Users\Jörg Müller\O'Connor state`, BrandSlug),
			wantCfg:  filepath.Join(`C:\Users\Profile`, ".config", BrandSlug),
		},
		{
			name:     "localappdata_when_no_xdg_state",
			localApp: `C:\Users\田中太郎\AppData\Local`,
			userProf: `C:\Users\田中太郎`,
			wantSt:   filepath.Join(`C:\Users\田中太郎\AppData\Local`, BrandSlug),
			wantCfg:  filepath.Join(`C:\Users\田中太郎`, ".config", BrandSlug),
		},
		{
			name:     "userprofile_fallback_for_state_and_cfg",
			userProf: `C:\Users\O'Connor Smith`,
			wantSt:   filepath.Join(`C:\Users\O'Connor Smith`, "AppData", "Local", BrandSlug),
			wantCfg:  filepath.Join(`C:\Users\O'Connor Smith`, ".config", BrandSlug),
		},
		{
			name:     "xdg_config_home_ignored",
			xdgCfg:   `C:\Ignored\XDG\Config`,
			userProf: `C:\Users\Alice`,
			wantSt:   filepath.Join(`C:\Users\Alice`, "AppData", "Local", BrandSlug),
			wantCfg:  filepath.Join(`C:\Users\Alice`, ".config", BrandSlug),
		},
		{
			name:     "homedrive_homepath_fallback",
			homeDrv:  `C:`,
			homePath: `\Users\Fallback User`,
			wantSt:   filepath.Join(`C:\Users\Fallback User`, "AppData", "Local", BrandSlug),
			wantCfg:  filepath.Join(`C:\Users\Fallback User`, ".config", BrandSlug),
		},
		{
			// Parity note: cli/amdx.py _state_home() returns $XDG_STATE_HOME verbatim without guarding relative paths.
			name:     "relative_xdg_state_home_matches_python_parity",
			xdgState: `rel\state`,
			localApp: `C:\Fallback\Local`,
			userProf: `C:\Users\Alice`,
			wantSt:   filepath.Join(`rel\state`, BrandSlug),
			wantCfg:  filepath.Join(`C:\Users\Alice`, ".config", BrandSlug),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", tc.xdgState)
			t.Setenv("XDG_CONFIG_HOME", tc.xdgCfg)
			t.Setenv("LOCALAPPDATA", tc.localApp)
			t.Setenv("USERPROFILE", tc.userProf)
			t.Setenv("HOMEDRIVE", tc.homeDrv)
			t.Setenv("HOMEPATH", tc.homePath)
			// Keep HOME distinct to prove Windows ignores HOME when USERPROFILE/HOMEDRIVE+HOMEPATH are set.
			t.Setenv("HOME", `C:\ShouldNotBeUsedOnWindows`)

			if got := StateA4sx(); got != tc.wantSt {
				t.Errorf("StateA4sx() = %q, want %q", got, tc.wantSt)
			}
			gotCfg, _ := CfgDirs()
			if gotCfg != tc.wantCfg {
				t.Errorf("CfgDirs()[0] = %q, want %q", gotCfg, tc.wantCfg)
			}
		})
	}
}
