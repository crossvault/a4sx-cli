package install

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

// A desktop update over a journal that can't be used goes through and says so. A damaged one is set aside, and with the
// switch on the update can still be taken back; one of a newer a4sx stays as it is, so this update can't.
func TestApplyDesktopOverAnUnusableJournal(t *testing.T) {
	apply := map[string]func(t *testing.T, root string) (*DesktopApplyResult, error){
		"windows": func(t *testing.T, root string) (*DesktopApplyResult, error) {
			_, old := make4BinaryWindowsZip(t, "v015")
			seed4BinFiles(t, filepath.Join(root, "install"), old, "0.1.5")
			raw, _ := make4BinaryWindowsZip(t, "v016")
			return applyDesktopWindowsZipCore(archiveOpts(t, root, "a4sx-desktop-0.1.6.zip", raw), filepath.Join(root, "install"))
		},
		"linux file": func(t *testing.T, root string) (*DesktopApplyResult, error) {
			_, old := make4BinaryLinuxTarGz(t, "v015")
			seed4BinFiles(t, filepath.Join(root, "install"), old, "0.1.5")
			raw, _ := make4BinaryLinuxTarGz(t, "v016")
			return applyDesktopLinuxTarGzCore(archiveOpts(t, root, "a4sx-desktop-0.1.6.tar.gz", raw), filepath.Join(root, "install", "a4sx-mesh"))
		},
		"linux folder": func(t *testing.T, root string) (*DesktopApplyResult, error) {
			_, old := make4BinaryLinuxTarGz(t, "v015")
			seed4BinFiles(t, filepath.Join(root, "install"), old, "0.1.5")
			raw, _ := make4BinaryLinuxTarGz(t, "v016")
			return applyDesktopLinuxTarGzCore(archiveOpts(t, root, "a4sx-desktop-0.1.6.tar.gz", raw), filepath.Join(root, "install"))
		},
		"mac": func(t *testing.T, root string) (*DesktopApplyResult, error) {
			app := filepath.Join(root, "Applications", DefaultMacAppDirName)
			_, old := make4BinaryDarwinAppTarGz(t, "0.1.5", "v015")
			seed4BinFiles(t, app, old, "")
			raw, _ := make4BinaryDarwinAppTarGz(t, "0.1.6", "v016")
			return applyDesktopDarwinBundleCore(archiveOpts(t, root, "a4sx-desktop-0.1.6.app.tar.gz", raw), app)
		},
	}
	for system, do := range apply {
		for _, on := range []bool{false, true} {
			for code, raw := range map[string]string{updatejournal.WarnSetAside: "{corrupt", updatejournal.WarnNewer: `{"v": 3, "state": "pending_verify"}`} {
				name := system + " " + code
				if on {
					name += " on"
				}
				t.Run(name, func(t *testing.T) {
					_, v1Path, v2Path := setupIsolatedJournalState(t, on)
					if err := os.MkdirAll(filepath.Dir(v2Path), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(v2Path, []byte(raw), 0o600); err != nil {
						t.Fatal(err)
					}
					res, err := do(t, t.TempDir())
					want := code
					if code == updatejournal.WarnSetAside && !on {
						want = updatejournal.WarnSetAsideOnly // no new journal
					}
					if err != nil || res.JournalWarning != want {
						t.Fatalf("%+v, %v", res, err)
					}
					now, _ := os.ReadFile(v2Path)
					if code == updatejournal.WarnNewer {
						if string(now) != raw || len(res.BackupPaths) != 0 {
							t.Fatalf("journal %q, kept %v", now, res.BackupPaths)
						}
						return
					}
					j, err := updatejournal.Load(v1Path)
					if err != nil || (j.State == updatejournal.StatePendingVerify) != on {
						t.Fatalf("journal %+v, %v", j, err)
					}
				})
			}
		}
	}
}

func archiveOpts(t *testing.T, root, name string, raw []byte) DesktopApplyOptions {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return DesktopApplyOptions{ArchivePath: p, ExpectedSHA256: testSHA256Bytes(raw), ExpectedSize: int64(len(raw))}
}

// Before a damaged journal is out of the way for good, every program of the folder has to be replaced: until then the
// copies of an earlier update may be the only way to a whole version. The next start cleans up only after that.
func TestOldCopiesOutliveAFailedInstallOverADamagedJournal(t *testing.T) {
	const copyOf = ".prev.0123456789abcdef"
	for _, on := range []bool{false, true} {
		for name, tc := range map[string]struct {
			do      func(t *testing.T, dir string) (string, error)
			fails   bool
			code    string
			journal bool // still where it was
			copies  bool
		}{
			"install fails after the exchange": {func(t *testing.T, dir string) (string, error) {
				return installOver(t, dir, true, true)
			}, true, "", true, true},
			"install without the app": {func(t *testing.T, dir string) (string, error) {
				return installOver(t, dir, false, false)
			}, false, updatejournal.WarnUnreadable, true, true},
			"whole install": {func(t *testing.T, dir string) (string, error) {
				return installOver(t, dir, true, false)
			}, false, updatejournal.WarnSetAsideOnly, false, false},
			"update fails in the exchange": {func(t *testing.T, dir string) (string, error) {
				n, old := 0, desktopRenameFunc
				desktopRenameFunc = func(a, b string) error {
					if n++; n == 4 {
						return errors.New("in use")
					}
					return old(a, b)
				}
				defer func() { desktopRenameFunc = old }()
				return updateOver(t, dir)
			}, true, "", !on, true},
			// With the switch on the new version still has to be confirmed.
			"update": {updateOver, false, updatejournal.WarnSetAside, false, on},
		} {
			if on {
				name += ", switch on"
			}
			t.Run(name, func(t *testing.T) {
				_, _, v2Path := setupIsolatedJournalState(t, on)
				dir := filepath.Join(t.TempDir(), "install")
				var files map[string][]byte
				if !strings.HasPrefix(name, "update") {
					files = map[string][]byte{
						ExeName():         []byte("v015-a4sx"),
						ProxyExeName():    []byte("v015-proxy"),
						WatchdogExeName(): []byte("v015-watchdog"),
						TrayExeName():     []byte("v015-mesh"),
					}
				} else {
					_, files = make4BinaryWindowsZip(t, "v015")
				}
				files[ExeName()+copyOf] = []byte("the only whole one")
				seed4BinFiles(t, dir, files, "0.1.5")
				if err := os.MkdirAll(filepath.Dir(v2Path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(v2Path, []byte("{corrupt"), 0o600); err != nil {
					t.Fatal(err)
				}
				if name == "update" && !on {
					tc.code = updatejournal.WarnSetAsideOnly
				}
				code, err := tc.do(t, dir)
				if (err != nil) != tc.fails || code != tc.code {
					t.Fatalf("code %q, %v", code, err)
				}
				if raw, _ := os.ReadFile(v2Path); (string(raw) == "{corrupt") != tc.journal {
					t.Fatalf("journal afterwards: %q", raw)
				}
				_ = CleanupDesktopOldFiles(dir)
				if _, err := os.Stat(filepath.Join(dir, ExeName()+copyOf)); (err == nil) != tc.copies {
					t.Fatalf("the old copy: %v, want it there: %v", err, tc.copies)
				}
			})
		}
	}
}

func updateOver(t *testing.T, dir string) (string, error) {
	raw, _ := make4BinaryWindowsZip(t, "v016")
	res, err := applyDesktopWindowsZipCore(archiveOpts(t, t.TempDir(), "a4sx-desktop-0.1.6.zip", raw), dir)
	if err != nil {
		return "", err
	}
	return res.JournalWarning, nil
}

func installOver(t *testing.T, dir string, app, fail bool) (string, error) {
	src := filepath.Join(t.TempDir(), "src")
	exe, hashes := writeFourBinaryBundle(t, src, "v016")
	t.Cleanup(SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()]))
	if !app {
		if err := os.Remove(filepath.Join(src, TrayExeName())); err != nil {
			t.Fatal(err)
		}
		delete(hashes, TrayExeName())
	}
	opts := InstallOptions{InstallDir: dir, SourceExe: exe, ExpectedHashes: hashes, SkipStartMenu: true,
		SourceCLIVersion: "1.0.3", SourceAppVersion: "0.1.6", ProbeInstalledCLIVersion: staticProbeVersion("1.0.2", nil),
		Reg: newMemReg(), TaskRunner: newMemTaskRunner(), AgyHomeDir: filepath.Join(t.TempDir(), "agy")}
	if fail {
		opts.EnableAutostart, opts.Reg = true, &failingReg{memReg: newMemReg(), setErr: errors.New("reg denied")}
	}
	res, err := Install(opts)
	if err != nil {
		return "", err
	}
	return res.JournalWarning, nil
}

// An uninstall that stops half-way closes the journal only if it got as far as the first old copy.
func TestAHalfUninstallAndTheWayBack(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	for name, tc := range map[string]struct {
		stuck string // a folder in place of this program: the uninstall can't delete it
		want  updatejournal.State
	}{
		"at the first program": {ExeName(), updatejournal.StatePendingVerify},
		"at a later one":       {WatchdogExeName(), updatejournal.StateIdle},
	} {
		t.Run(name, func(t *testing.T) {
			tmp := t.TempDir()
			dir, state := filepath.Join(tmp, "Programs", "a4sx"), filepath.Join(tmp, "state")
			if _, err := Install(InstallOptions{InstallDir: dir, StateDir: state, SourceExe: writeFakeSourceExe(t, tmp, []byte("a4sx")), SkipStartMenu: true, Reg: newMemReg()}); err != nil {
				t.Fatal(err)
			}
			m, err := ReadManifest(filepath.Join(dir, ManifestFileName))
			if err != nil {
				t.Fatal(err)
			}
			if wd := filepath.Join(dir, WatchdogExeName()); tc.stuck == WatchdogExeName() {
				m.Files = appendUniqueCleanPath(m.Files, wd)
				if err := WriteManifest(filepath.Join(dir, ManifestFileName), m); err != nil {
					t.Fatal(err)
				}
			}
			jp := resolveDesktopJournalPathForStateDir(state)
			seedScopedJournal(t, jp, updatejournal.StatePendingVerify, dir, []string{ExeName()})
			stuck := filepath.Join(dir, tc.stuck)
			_ = os.Remove(stuck)
			if err := os.MkdirAll(filepath.Join(stuck, "x"), 0o700); err != nil {
				t.Fatal(err)
			}
			if _, err := Uninstall(UninstallOptions{InstallDir: dir, StateDir: state, SkipStopProxies: true, Reg: newMemReg()}); err == nil {
				t.Fatal("the uninstall went through")
			}
			if j, err := updatejournal.Load(jp); err != nil || j.State != tc.want {
				t.Fatalf("journal %+v, %v", j, err)
			}
		})
	}
}

// The way back of an update stopped in the middle and its journal got damaged: the folder holds programs of two versions.
// If the next update fails too, the watchdog must go back to the old version, not to that mix.
func TestTheWayBackFromAHalfExchangedFolderIsAWholeVersion(t *testing.T) {
	const tok = "0123456789abcdef"
	names := []string{"a4sx-mesh.exe", "a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-watchdog.exe"}
	for name, tc := range map[string]struct {
		copies  []string // programs of 0.1.6 whose old copy (0.1.5) is still there; nil: only a4sx.exe
		lost    string   // a program of 0.1.6 whose old copy a cleaner deleted
		gone    string   // a program that isn't there at all
		state   string   // of the damaged journal; "" = rolling_back
		token   string   // of the old copies it names; "" = tok
		other   bool     // it names another folder
		cut     string   // its list ends four letters after this; "" = the whole list
		nothing bool     // nothing of it can be read
		version string
		whole   bool
	}{
		"half":                                 {version: "0.1.5", whole: true},
		"a cleaner deleted an old copy":        {lost: "a4sx-ipc-proxy.exe", version: "0.1.6"},
		"the sum of an old program is cut off": {cut: `"a4sx-watchdog.exe.prev.` + tok + `","prev_sha256":"`, version: "0.1.6"},
		"an old program is cut off":            {cut: `"rel_path":"a4sx-ipc-proxy.exe"`, version: "0.1.6"},
		"a program is missing":                 {gone: "a4sx-watchdog.exe", version: "0.1.6"},
		"a missing program is cut off too":     {gone: "a4sx-watchdog.exe", cut: `"rel_path":"a4sx-watch`, version: "0.1.6"},
		"the update had been confirmed":        {state: "committed", version: "0.1.6"},
		"copies of another update":             {token: "ffffffffffffffff", version: "0.1.6"},
		"another folder":                       {other: true, version: "0.1.6"},
		"nothing readable":                     {nothing: true, version: "0.1.6"},
		"whole 0.1.6":                          {copies: names, state: "pending_verify", version: "0.1.6"},
	} {
		t.Run(name, func(t *testing.T) {
			_, v1Path, v2Path := setupIsolatedJournalState(t, true)
			dir := filepath.Join(t.TempDir(), "install")
			_, first := make4BinaryWindowsZip(t, "v015")
			_, second := make4BinaryWindowsZip(t, "v016")
			raw, third := make4BinaryWindowsZip(t, "v017")
			if tc.copies == nil {
				tc.copies = []string{"a4sx.exe"}
			}
			files := map[string][]byte{}
			for n, b := range first {
				files[n] = b
			}
			for _, n := range tc.copies {
				files[n], files[n+".prev."+tok] = second[n], first[n]
			}
			if tc.lost != "" {
				files[tc.lost] = second[tc.lost]
			}
			delete(files, tc.gone)
			seed4BinFiles(t, dir, files, "0.1.6")

			// The damaged journal: v2 ends right after its list of programs, or earlier; v1 is whole.
			j := &updatejournal.JournalV2{V: 2, State: "rolling_back", Kind: updatejournal.KindDesktopFiles, InstallDir: dir, TargetVersion: "0.1.6", PrevVersion: "0.1.5"}
			if tc.state != "" {
				j.State = updatejournal.State(tc.state)
			}
			if tc.token == "" {
				tc.token = tok
			}
			if tc.other {
				j.InstallDir = filepath.Join(t.TempDir(), "other")
			}
			for _, n := range names {
				j.Files = append(j.Files, updatejournal.FileEntry{RelPath: n, PrevRelPath: n + ".prev." + tc.token, PrevSHA256: testSHA256Bytes(first[n]), TargetSHA256: testSHA256Bytes(second[n])})
			}
			v2, err := json.Marshal(j)
			if err != nil {
				t.Fatal(err)
			}
			exe := filepath.Join(j.InstallDir, names[0])
			v1, err := json.Marshal(map[string]any{"v": 1, "state": j.State, "target_exe": exe, "prev_exe": exe + ".prev." + tc.token, "prev_version": "0.1.5"})
			if err != nil {
				t.Fatal(err)
			}
			text, _, _ := strings.Cut(string(v2), `"attempts"`)
			if tc.cut != "" {
				before, after, found := strings.Cut(text, tc.cut)
				if !found {
					t.Fatalf("%s isn't in %s", tc.cut, text)
				}
				text = before + tc.cut + after[:4]
			}
			if tc.nothing {
				text, v1 = "{corrupt", []byte("{")
			}
			if err := os.MkdirAll(filepath.Dir(v2Path), 0o700); err != nil {
				t.Fatal(err)
			}
			for p, b := range map[string][]byte{v2Path: []byte(text), v1Path: v1} {
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
			}

			if _, err := applyDesktopWindowsZipCore(archiveOpts(t, t.TempDir(), "a4sx-desktop-0.1.7.zip", raw), dir); err != nil {
				t.Fatal(err)
			}
			for n, want := range third {
				if got, _ := os.ReadFile(filepath.Join(dir, n)); string(got) != string(want) {
					t.Fatalf("%s isn't 0.1.7", n)
				}
			}
			back, err := updatejournal.ExecuteRollback(v1Path, "crash")
			if err != nil || back.PrevVersion != tc.version {
				t.Fatalf("%+v, %v", back, err)
			}
			for _, n := range names {
				want := files[n]
				if tc.whole {
					want = first[n]
				} else if n == tc.gone {
					want = third[n] // it had no version to go back to
				}
				if got, _ := os.ReadFile(filepath.Join(dir, n)); string(got) != string(want) {
					t.Errorf("%s = %q, want %q", n, got, want)
				}
			}
			if d, err := ReadDesktopInstall(filepath.Join(dir, DesktopInstallFileName)); err != nil || d.AppVersion != tc.version {
				t.Fatalf("record %+v, %v", d, err)
			}
		})
	}
}
