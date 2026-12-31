package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func seedScopedJournal(t *testing.T, v1Path string, state updatejournal.State, installDir string, relFiles []string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(v1Path), 0o700); err != nil {
		t.Fatal(err)
	}
	entries := make([]updatejournal.FileEntry, 0, len(relFiles))
	for _, rf := range relFiles {
		entries = append(entries, updatejournal.FileEntry{
			RelPath:      rf,
			PrevRelPath:  rf + ".prev.0123456789abcdef",
			PrevSHA256:   strings.Repeat("a", 64),
			TargetSHA256: strings.Repeat("b", 64),
		})
	}
	j, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:   v1Path,
		Kind:          updatejournal.KindDesktopFiles,
		InstallDir:    installDir,
		TargetVersion: "0.2.0",
		PrevVersion:   "0.1.9",
		Files:         entries,
		MaxAttempts:   3,
		VerifyWindow:  90 * time.Second,
	})
	if err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	if state == updatejournal.StateRollingBack {
		j.State = updatejournal.StateRollingBack
		raw, err := json.MarshalIndent(j, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(updatejournal.V2Path(v1Path), append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScopedJournalClearOnInstallAndUninstall(t *testing.T) {
	t.Run("other_folder_install_and_uninstall_preserve_folder1_journal", func(t *testing.T) {
		tmp := t.TempDir()
		stateDir := filepath.Join(tmp, "state")
		dir1 := filepath.Join(tmp, "folder-1")
		dir2 := filepath.Join(tmp, "folder-2")
		srcDir := filepath.Join(tmp, "src")
		for _, d := range []string{dir1, srcDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		srcExe := filepath.Join(srcDir, ExeName())
		if err := os.WriteFile(srcExe, []byte("cli-v3"), 0o700); err != nil {
			t.Fatal(err)
		}

		jp := resolveDesktopJournalPathForStateDir(stateDir)
		seedScopedJournal(t, jp, updatejournal.StatePendingVerify, dir1, []string{ExeName()})

		reg := newMemReg()
		tr := newMemTaskRunner()
		// Install into folder-2 must NOT close folder-1's journal.
		if _, err := Install(InstallOptions{
			InstallDir:    dir2,
			StateDir:      stateDir,
			SourceExe:     srcExe,
			SkipStartMenu: true,
			Reg:           reg,
			TaskRunner:    tr,
			AgyHomeDir:    filepath.Join(tmp, "agy-home"),
		}); err != nil {
			t.Fatalf("Install folder-2: %v", err)
		}
		j, err := updatejournal.Load(jp)
		if err != nil || j.State != updatejournal.StatePendingVerify || j.InstallDir != dir1 {
			t.Fatalf("folder-2 Install must preserve folder-1 journal: state=%q dir=%q err=%v", j.State, j.InstallDir, err)
		}

		// Uninstall folder-2 must NOT close folder-1's journal.
		if _, err := Uninstall(UninstallOptions{
			InstallDir:      dir2,
			StateDir:        stateDir,
			SkipStopProxies: true,
			KeepPlugin:      true,
			Reg:             reg,
			TaskRunner:      tr,
			AgyHomeDir:      filepath.Join(tmp, "agy-home"),
		}); err != nil {
			t.Fatalf("Uninstall folder-2: %v", err)
		}
		j, err = updatejournal.Load(jp)
		if err != nil || j.State != updatejournal.StatePendingVerify || j.InstallDir != dir1 {
			t.Fatalf("folder-2 Uninstall must preserve folder-1 journal: state=%q dir=%q err=%v", j.State, j.InstallDir, err)
		}
	})

	t.Run("in_place_upgrade_install_clears_pending_verify_and_rolling_back", func(t *testing.T) {
		for _, st := range []updatejournal.State{updatejournal.StatePendingVerify, updatejournal.StateRollingBack} {
			t.Run(string(st), func(t *testing.T) {
				tmp := t.TempDir()
				stateDir := filepath.Join(tmp, "state")
				installDir := filepath.Join(tmp, "install")
				srcV2 := filepath.Join(tmp, "v2", ExeName())
				srcV3 := filepath.Join(tmp, "v3", ExeName())
				for _, p := range []string{srcV2, srcV3} {
					if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, []byte("bin-"+filepath.Base(filepath.Dir(p))), 0o700); err != nil {
						t.Fatal(err)
					}
				}

				reg := newMemReg()
				tr := newMemTaskRunner()
				agyHome := filepath.Join(tmp, "agy-home")
				// Initial install (v2)
				if _, err := Install(InstallOptions{
					InstallDir:    installDir,
					StateDir:      stateDir,
					SourceExe:     srcV2,
					SkipStartMenu: true,
					Reg:           reg,
					TaskRunner:    tr,
					AgyHomeDir:    agyHome,
				}); err != nil {
					t.Fatalf("initial Install: %v", err)
				}

				jp := resolveDesktopJournalPathForStateDir(stateDir)
				seedScopedJournal(t, jp, st, installDir, []string{ExeName()})

				// In-place upgrade install (v3) over existing installDir MUST clear journal.
				if _, err := Install(InstallOptions{
					InstallDir:    installDir,
					StateDir:      stateDir,
					SourceExe:     srcV3,
					SkipStartMenu: true,
					Reg:           reg,
					TaskRunner:    tr,
					AgyHomeDir:    agyHome,
				}); err != nil {
					t.Fatalf("upgrade Install: %v", err)
				}
				j, err := updatejournal.Load(jp)
				if err != nil || j.State != updatejournal.StateIdle {
					t.Fatalf("upgrade Install should clear %s journal, got state=%q err=%v", st, j.State, err)
				}
			})
		}
	})

	t.Run("same_folder_and_same_v2_reinstall_preserve_pending_verify", func(t *testing.T) {
		tmp := t.TempDir()
		stateDir := filepath.Join(tmp, "state")
		installDir := filepath.Join(tmp, "install")
		v2Bytes := []byte("cli-v2-unverified")
		srcV2 := filepath.Join(tmp, "dl", ExeName())
		if err := os.MkdirAll(filepath.Dir(srcV2), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(srcV2, v2Bytes, 0o700); err != nil {
			t.Fatal(err)
		}

		reg := newMemReg()
		tr := newMemTaskRunner()
		agyHome := filepath.Join(tmp, "agy-home")
		if _, err := Install(InstallOptions{
			InstallDir:    installDir,
			StateDir:      stateDir,
			SourceExe:     srcV2,
			SkipStartMenu: true,
			Reg:           reg,
			TaskRunner:    tr,
			AgyHomeDir:    agyHome,
		}); err != nil {
			t.Fatalf("initial Install: %v", err)
		}

		v2Hash, err := updatejournal.HashFileNoFollow(filepath.Join(installDir, ExeName()))
		if err != nil {
			t.Fatal(err)
		}
		jp := resolveDesktopJournalPathForStateDir(stateDir)
		if err := os.MkdirAll(filepath.Dir(jp), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := updatejournal.BeginPendingSet(updatejournal.PendingSpec{
			JournalPath:   jp,
			Kind:          updatejournal.KindCLI,
			InstallDir:    installDir,
			TargetVersion: "0.2.0",
			PrevVersion:   "0.1.9",
			Files: []updatejournal.FileEntry{{
				RelPath:      ExeName(),
				PrevRelPath:  ExeName() + ".prev.0123456789abcdef",
				PrevSHA256:   strings.Repeat("a", 64),
				TargetSHA256: v2Hash,
			}},
			MaxAttempts:  3,
			VerifyWindow: 90 * time.Second,
		}); err != nil {
			t.Fatalf("BeginPendingSet: %v", err)
		}

		// 1) In-place Install from the installed folder itself (e.g. `a4sx install --autostart`):
		// must keep pending_verify open.
		if _, err := Install(InstallOptions{
			InstallDir:    installDir,
			StateDir:      stateDir,
			SourceExe:     filepath.Join(installDir, ExeName()),
			SkipStartMenu: true,
			Reg:           reg,
			TaskRunner:    tr,
			AgyHomeDir:    agyHome,
		}); err != nil {
			t.Fatalf("same-folder Install: %v", err)
		}
		j, err := updatejournal.Load(jp)
		if err != nil || j.State != updatejournal.StatePendingVerify {
			t.Fatalf("same-folder Install must keep pending_verify open; got state=%q err=%v", j.State, err)
		}

		// 2) Re-installing the exact same v2 bytes from a download folder:
		// disk content still equals TargetSHA256, so pending_verify must stay open.
		if _, err := Install(InstallOptions{
			InstallDir:    installDir,
			StateDir:      stateDir,
			SourceExe:     srcV2,
			SkipStartMenu: true,
			Reg:           reg,
			TaskRunner:    tr,
			AgyHomeDir:    agyHome,
		}); err != nil {
			t.Fatalf("same-content Install: %v", err)
		}
		j, err = updatejournal.Load(jp)
		if err != nil || j.State != updatejournal.StatePendingVerify {
			t.Fatalf("same-content v2 Install must keep pending_verify open; got state=%q err=%v", j.State, err)
		}
	})

	// The journal's trouble never leaves an install half done, and never needs a person to delete a file.
	for _, tc := range []struct {
		name, raw, code string
		moved           bool
	}{
		{"damaged", "{corrupt", updatejournal.WarnSetAsideOnly, true},
		{"newer", `{"v": 3, "state": "resting"}`, updatejournal.WarnNewer, false},
	} {
		for _, sw := range []string{"1", ""} {
			t.Run(tc.name+"_journal_switch_"+sw, func(t *testing.T) {
				t.Setenv(RollbackJournalEnv, sw)
				tmp := t.TempDir()
				stateDir, installDir := filepath.Join(tmp, "state"), filepath.Join(tmp, "install")
				srcExe := filepath.Join(tmp, "src", ExeName())
				jp := resolveDesktopJournalPathForStateDir(stateDir)
				v2p := updatejournal.V2Path(jp)
				for _, d := range []string{filepath.Dir(srcExe), filepath.Dir(v2p)} {
					if err := os.MkdirAll(d, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(srcExe, []byte("cli-v3"), 0o700); err != nil {
					t.Fatal(err)
				}
				seed := func() {
					if err := os.WriteFile(v2p, []byte(tc.raw), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				check := func(what, code string, err error) {
					t.Helper()
					if err != nil || code != tc.code {
						t.Fatalf("%s: %v, warning %q, want %q", what, err, code, tc.code)
					}
					raw, rerr := os.ReadFile(v2p)
					if tc.moved != os.IsNotExist(rerr) || !tc.moved && string(raw) != tc.raw {
						t.Fatalf("%s: journal afterwards %q, %v", what, raw, rerr)
					}
					if aside, _ := filepath.Glob(v2p + ".damaged-*"); tc.moved != (len(aside) == 1) {
						t.Fatalf("%s: set aside: %v", what, aside)
					} else if len(aside) == 1 {
						if raw, _ := os.ReadFile(aside[0]); string(raw) != tc.raw {
							t.Fatalf("%s: set aside as %q", what, raw)
						}
						_ = os.Remove(aside[0])
					}
				}
				reg, tr, agy := newMemReg(), newMemTaskRunner(), filepath.Join(tmp, "agy-home")
				seed()
				res, err := Install(InstallOptions{InstallDir: installDir, StateDir: stateDir, SourceExe: srcExe,
					SkipStartMenu: true, Reg: reg, TaskRunner: tr, AgyHomeDir: agy})
				if err != nil {
					t.Fatal(err)
				}
				check("Install", res.JournalWarning, err)
				seed()
				ures, err := Uninstall(UninstallOptions{InstallDir: installDir, StateDir: stateDir, SkipStopProxies: true,
					KeepPlugin: true, Reg: reg, TaskRunner: tr, AgyHomeDir: agy})
				if err != nil {
					t.Fatal(err)
				}
				check("Uninstall", ures.JournalWarning, err)
			})
		}
	}
}
