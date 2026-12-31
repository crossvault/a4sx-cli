package status

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

type fakeWindowsRunStore struct {
	runValues      map[string]string
	approvedValues map[string][]byte
	approvedErr    map[string]error
	writes         int
	lastWriteName  string
	lastWriteVal   string
}

func (f *fakeWindowsRunStore) ReadRunValue(name string) (string, bool, error) {
	v, ok := f.runValues[name]
	return v, ok, nil
}

func (f *fakeWindowsRunStore) WriteRunValue(name, val string) error {
	f.writes++
	f.lastWriteName = name
	f.lastWriteVal = val
	if f.runValues == nil {
		f.runValues = map[string]string{}
	}
	f.runValues[name] = val
	return nil
}

func (f *fakeWindowsRunStore) ReadStartupApproved(name string) ([]byte, bool, error) {
	if err := f.approvedErr[name]; err != nil {
		return nil, false, err
	}
	v, ok := f.approvedValues[name]
	return v, ok, nil
}

func TestHealWindowsRunAutostart(t *testing.T) {
	existingFile := filepath.Join(t.TempDir(), "a4sx-mesh.exe")
	if err := os.WriteFile(existingFile, []byte("exe"), 0o600); err != nil {
		t.Fatal(err)
	}
	existingFI, err := os.Stat(existingFile)
	if err != nil {
		t.Fatal(err)
	}

	statMissing := func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	statExists := func(string) (os.FileInfo, error) { return existingFI, nil }
	statPermErr := func(string) (os.FileInfo, error) { return nil, os.ErrPermission }

	t.Run("missing_entry_is_noop", func(t *testing.T) {
		store := &fakeWindowsRunStore{runValues: map[string]string{}}
		healed, err := healWindowsRunAutostart(store, DesktopAutostartID, `C:\Users\alice\New\a4sx-mesh.exe`, statMissing, trustedAlways)
		if err != nil || healed || store.writes != 0 {
			t.Fatalf("got healed=%v err=%v writes=%d, want no-op", healed, err, store.writes)
		}
	})

	t.Run("existing_old_exe_changes_nothing", func(t *testing.T) {
		orig := `"C:\Users\alice\Old Folder\a4sx-mesh.exe" --hidden`
		store := &fakeWindowsRunStore{runValues: map[string]string{DesktopAutostartID: orig}}
		healed, err := healWindowsRunAutostart(store, DesktopAutostartID, `C:\Users\alice\New\a4sx-mesh.exe`, statExists, trustedAlways)
		if err != nil || healed || store.writes != 0 || store.runValues[DesktopAutostartID] != orig {
			t.Fatalf("existing old exe must not be touched: healed=%v err=%v writes=%d val=%q", healed, err, store.writes, store.runValues[DesktopAutostartID])
		}
	})

	t.Run("non_notexist_stat_error_changes_nothing", func(t *testing.T) {
		orig := `C:\Users\alice\Old\a4sx-mesh.exe --hidden`
		store := &fakeWindowsRunStore{runValues: map[string]string{DesktopAutostartID: orig}}
		healed, err := healWindowsRunAutostart(store, DesktopAutostartID, `C:\Users\alice\New\a4sx-mesh.exe`, statPermErr, trustedAlways)
		if err != nil || healed || store.writes != 0 {
			t.Fatalf("non-NotExist stat error must not rewrite entry: healed=%v err=%v writes=%d", healed, err, store.writes)
		}
	})

	t.Run("missing_old_exe_rewrites_preserving_flags_and_quoting_spaces", func(t *testing.T) {
		store := &fakeWindowsRunStore{
			runValues: map[string]string{
				DesktopAutostartID: `C:\Users\alice\Old\a4sx-mesh.exe --hidden --release-webview`,
			},
			// StartupApproved 0x02 = enabled in Task Manager.
			approvedValues: map[string][]byte{
				DesktopAutostartID: {0x02, 0x00, 0x00, 0x00},
			},
		}
		healed, err := healWindowsRunAutostart(store, DesktopAutostartID, `C:\Users\alice\My Apps\a4sx-mesh.exe`, statMissing, trustedAlways)
		if err != nil || !healed || store.writes != 1 {
			t.Fatalf("expected rewrite: healed=%v err=%v writes=%d", healed, err, store.writes)
		}
		want := `"C:\Users\alice\My Apps\a4sx-mesh.exe" --hidden --release-webview`
		if store.lastWriteVal != want {
			t.Fatalf("rewritten value = %q, want %q", store.lastWriteVal, want)
		}
	})

	t.Run("missing_old_exe_quoted_to_unquoted_canonical_format", func(t *testing.T) {
		store := &fakeWindowsRunStore{
			runValues: map[string]string{
				DesktopAutostartID: `"C:\Users\alice\Old Folder\A4SX-MESH.EXE" --hidden`,
			},
		}
		healed, err := healWindowsRunAutostart(store, DesktopAutostartID, `C:\Users\alice\a4sx\a4sx-mesh.exe`, statMissing, trustedAlways)
		if err != nil || !healed || store.writes != 1 {
			t.Fatalf("expected rewrite: healed=%v err=%v writes=%d", healed, err, store.writes)
		}
		want := `C:\Users\alice\a4sx\a4sx-mesh.exe --hidden`
		if store.lastWriteVal != want {
			t.Fatalf("rewritten value = %q, want %q", store.lastWriteVal, want)
		}
	})

	t.Run("foreign_command_is_never_touched", func(t *testing.T) {
		orig := `C:\Windows\System32\notepad.exe --hidden`
		store := &fakeWindowsRunStore{runValues: map[string]string{DesktopAutostartID: orig}}
		healed, err := healWindowsRunAutostart(store, DesktopAutostartID, `C:\Users\alice\New\a4sx-mesh.exe`, statMissing, trustedAlways)
		if err != nil || healed || store.writes != 0 || store.runValues[DesktopAutostartID] != orig {
			t.Fatalf("foreign command must not be touched: healed=%v err=%v writes=%d", healed, err, store.writes)
		}
	})

	t.Run("disabled_in_startup_approved_is_noop", func(t *testing.T) {
		orig := `C:\Users\alice\Old\a4sx-mesh.exe --hidden`
		store := &fakeWindowsRunStore{
			runValues: map[string]string{DesktopAutostartID: orig},
			// 0x03 marks disabled in Windows Task Manager Startup Apps.
			approvedValues: map[string][]byte{DesktopAutostartID: {0x03, 0x00, 0x00, 0x00}},
		}
		healed, err := healWindowsRunAutostart(store, DesktopAutostartID, `C:\Users\alice\New\a4sx-mesh.exe`, statMissing, trustedAlways)
		if err != nil || healed || store.writes != 0 {
			t.Fatalf("disabled entry must not be rewritten: healed=%v err=%v writes=%d", healed, err, store.writes)
		}
	})

	t.Run("already_current_exe_is_noop", func(t *testing.T) {
		orig := `C:\Users\alice\App\a4sx-mesh.exe --hidden`
		store := &fakeWindowsRunStore{runValues: map[string]string{DesktopAutostartID: orig}}
		healed, err := healWindowsRunAutostart(store, DesktopAutostartID, `c:\users\alice\app\a4sx-mesh.exe`, statMissing, trustedAlways)
		if err != nil || healed || store.writes != 0 {
			t.Fatalf("already-current entry must be a no-op: healed=%v err=%v writes=%d", healed, err, store.writes)
		}
	})

	t.Run("installer_run_a4sx_healed_when_old_exe_missing", func(t *testing.T) {
		store := &fakeWindowsRunStore{
			runValues: map[string]string{
				install.RunValueName: `"C:\Users\alice\Old Dir\a4sx-mesh.exe" --hidden`,
			},
		}
		healed, err := healWindowsRunAutostartAll(store, []string{DesktopAutostartID, install.RunValueName}, `C:\Users\alice\Moved Dir\a4sx-mesh.exe`, statMissing, trustedAlways)
		if err != nil || !healed || store.writes != 1 {
			t.Fatalf("expected Run\\a4sx rewrite: healed=%v err=%v writes=%d", healed, err, store.writes)
		}
		want := `"C:\Users\alice\Moved Dir\a4sx-mesh.exe" --hidden`
		if store.runValues[install.RunValueName] != want {
			t.Fatalf("Run\\a4sx = %q, want %q", store.runValues[install.RunValueName], want)
		}
	})

	t.Run("signin_flag_stays_and_a_switched_off_entry_stays_as_it_is", func(t *testing.T) {
		const old = `"C:\Users\alice\Old Dir\a4sx-mesh.exe" --hidden --signin`
		store := &fakeWindowsRunStore{runValues: map[string]string{install.RunValueName: old}}
		heal := func() string {
			if _, err := healWindowsRunAutostartAll(store, []string{install.RunValueName}, `C:\Users\alice\Moved Dir\a4sx-mesh.exe`, statMissing, trustedAlways); err != nil {
				t.Fatal(err)
			}
			return store.runValues[install.RunValueName]
		}
		if got := heal(); got != `"C:\Users\alice\Moved Dir\a4sx-mesh.exe" --hidden --signin` {
			t.Errorf("moved: %s", got)
		}
		store.runValues[install.RunValueName] = old
		store.approvedValues = map[string][]byte{install.RunValueName: {3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}}
		if got := heal(); got != old {
			t.Errorf("switched off, and written: %s", got)
		}
	})

	t.Run("installer_run_a4sx_untouched_when_old_exists_or_foreign", func(t *testing.T) {
		origExisting := `C:\Users\alice\Old\a4sx-mesh.exe --hidden`
		store1 := &fakeWindowsRunStore{runValues: map[string]string{install.RunValueName: origExisting}}
		healed, err := healWindowsRunAutostartAll(store1, []string{DesktopAutostartID, install.RunValueName}, `C:\Users\alice\New\a4sx-mesh.exe`, statExists, trustedAlways)
		if err != nil || healed || store1.writes != 0 || store1.runValues[install.RunValueName] != origExisting {
			t.Fatalf("existing old exe in Run\\a4sx must not change: healed=%v err=%v writes=%d", healed, err, store1.writes)
		}

		origForeign := `C:\Users\alice\Old\other-tool.exe --hidden`
		store2 := &fakeWindowsRunStore{runValues: map[string]string{install.RunValueName: origForeign}}
		healed, err = healWindowsRunAutostartAll(store2, []string{DesktopAutostartID, install.RunValueName}, `C:\Users\alice\New\a4sx-mesh.exe`, statMissing, trustedAlways)
		if err != nil || healed || store2.writes != 0 || store2.runValues[install.RunValueName] != origForeign {
			t.Fatalf("foreign exe in Run\\a4sx must not change: healed=%v err=%v writes=%d", healed, err, store2.writes)
		}
	})

	t.Run("installer_run_a4sx_untouched_when_startup_approved_disabled", func(t *testing.T) {
		orig := `C:\Users\alice\Old\a4sx-mesh.exe --hidden`
		store := &fakeWindowsRunStore{
			runValues:      map[string]string{install.RunValueName: orig},
			approvedValues: map[string][]byte{install.RunValueName: {0x03, 0x00, 0x00, 0x00}},
		}
		healed, err := healWindowsRunAutostartAll(store, []string{DesktopAutostartID, install.RunValueName}, `C:\Users\alice\New\a4sx-mesh.exe`, statMissing, trustedAlways)
		if err != nil || healed || store.writes != 0 {
			t.Fatalf("disabled Run\\a4sx must not be rewritten: healed=%v err=%v writes=%d", healed, err, store.writes)
		}
	})

	t.Run("startup_approved_read_error_fails_closed", func(t *testing.T) {
		orig := `C:\Users\alice\Old\a4sx-mesh.exe --hidden`
		store := &fakeWindowsRunStore{
			runValues:   map[string]string{install.RunValueName: orig},
			approvedErr: map[string]error{install.RunValueName: os.ErrPermission},
		}
		healed, err := healWindowsRunAutostartAll(store, []string{DesktopAutostartID, install.RunValueName}, `C:\Users\alice\New\a4sx-mesh.exe`, statMissing, trustedAlways)
		if !errors.Is(err, os.ErrPermission) || healed || store.writes != 0 || store.runValues[install.RunValueName] != orig {
			t.Fatalf("StartupApproved read error must fail closed: healed=%v err=%v writes=%d val=%q", healed, err, store.writes, store.runValues[install.RunValueName])
		}
	})

	t.Run("both_a4sx_and_a4sx_mesh_evaluated_independently", func(t *testing.T) {
		origDisabled := `C:\Users\alice\Old1\a4sx-mesh.exe --hidden`
		store := &fakeWindowsRunStore{
			runValues: map[string]string{
				DesktopAutostartID:   origDisabled,
				install.RunValueName: `C:\Users\alice\Old2\a4sx-mesh.exe --hidden`,
			},
			approvedValues: map[string][]byte{
				DesktopAutostartID:   {0x03, 0x00, 0x00, 0x00}, // disabled
				install.RunValueName: {0x02, 0x00, 0x00, 0x00}, // enabled
			},
		}
		healed, err := healWindowsRunAutostartAll(store, []string{DesktopAutostartID, install.RunValueName}, `C:\Users\alice\New\a4sx-mesh.exe`, statMissing, trustedAlways)
		if err != nil || !healed || store.writes != 1 {
			t.Fatalf("expected only enabled Run\\a4sx healed: healed=%v err=%v writes=%d", healed, err, store.writes)
		}
		if store.runValues[DesktopAutostartID] != origDisabled {
			t.Fatalf("disabled Run\\a4sx-mesh must stay untouched, got %q", store.runValues[DesktopAutostartID])
		}
		if want := `C:\Users\alice\New\a4sx-mesh.exe --hidden`; store.runValues[install.RunValueName] != want {
			t.Fatalf("enabled Run\\a4sx = %q, want %q", store.runValues[install.RunValueName], want)
		}
	})
}

func TestHealLinuxDesktopAutostart(t *testing.T) {
	existingFile := filepath.Join(t.TempDir(), "a4sx-mesh")
	if err := os.WriteFile(existingFile, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	existingFI, err := os.Stat(existingFile)
	if err != nil {
		t.Fatal(err)
	}
	statMissing := func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	statExists := func(string) (os.FileInfo, error) { return existingFI, nil }
	statIOErr := func(string) (os.FileInfo, error) { return nil, errors.New("eio") }

	writeDesktop := func(t *testing.T, body string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), DesktopAutostartID+".desktop")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("missing_entry_is_noop", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), DesktopAutostartID+".desktop")
		healed, err := healLinuxDesktopAutostart(p, "/home/alice/new/a4sx-mesh", statMissing)
		if err != nil || healed {
			t.Fatalf("got healed=%v err=%v, want false/nil", healed, err)
		}
		if _, serr := os.Stat(p); !os.IsNotExist(serr) {
			t.Fatalf("missing desktop file must not be created")
		}
	})

	t.Run("existing_old_exe_changes_nothing", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=a4sx Mesh\nExec=/home/alice/old/a4sx-mesh --hidden\nX-GNOME-Autostart-enabled=true\nHidden=false\n"
		p := writeDesktop(t, orig)
		healed, err := healLinuxDesktopAutostart(p, "/home/alice/new/a4sx-mesh", statExists)
		if err != nil || healed {
			t.Fatalf("existing old exe must not change anything: healed=%v err=%v", healed, err)
		}
		got, _ := os.ReadFile(p)
		if string(got) != orig {
			t.Fatalf("file changed unexpectedly: %q", string(got))
		}
	})

	t.Run("non_notexist_stat_error_changes_nothing", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=a4sx Mesh\nExec=/home/alice/old/a4sx-mesh --hidden\nX-GNOME-Autostart-enabled=true\n"
		p := writeDesktop(t, orig)
		healed, err := healLinuxDesktopAutostart(p, "/home/alice/new/a4sx-mesh", statIOErr)
		if err != nil || healed {
			t.Fatalf("non-NotExist stat error must not rewrite: healed=%v err=%v", healed, err)
		}
	})

	t.Run("missing_old_exe_rewrites_preserving_args_and_escaping", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=a4sx Mesh\nExec=\"/home/alice/old dir/a4sx-mesh\" --hidden\nX-GNOME-Autostart-enabled=true\nHidden=false\nNoDisplay=false\nTerminal=false\n"
		p := writeDesktop(t, orig)
		healed, err := healLinuxDesktopAutostart(p, "/home/alice/my apps/a4sx-mesh", statMissing)
		if err != nil || !healed {
			t.Fatalf("expected rewrite: healed=%v err=%v", healed, err)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		wantExec := `Exec="/home/alice/my apps/a4sx-mesh" --hidden`
		if !strings.Contains(string(got), wantExec) {
			t.Fatalf("rewritten desktop file missing %q:\n%s", wantExec, string(got))
		}
		if !strings.Contains(string(got), "X-GNOME-Autostart-enabled=true") || !strings.Contains(string(got), "Name=a4sx Mesh") {
			t.Fatalf("rewritten desktop file lost existing keys:\n%s", string(got))
		}
	})

	t.Run("linux_exec_percent_escaped_as_double_percent_and_roundtrips", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=a4sx Mesh\nExec=/home/alice/old/a4sx-mesh --hidden\nX-GNOME-Autostart-enabled=true\n"
		p := writeDesktop(t, orig)
		targetExe := "/home/alice/100%work dir/a4sx-mesh"
		healed, err := healLinuxDesktopAutostart(p, targetExe, statMissing)
		if err != nil || !healed {
			t.Fatalf("expected rewrite for percent path: healed=%v err=%v", healed, err)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		wantExec := `Exec="/home/alice/100%%work dir/a4sx-mesh" --hidden`
		if !strings.Contains(string(got), wantExec) {
			t.Fatalf("rewritten desktop file missing escaped percent %q:\n%s", wantExec, string(got))
		}
		// Running again against the same targetExe must be a clean no-op (percent unescaping matches).
		healedAgain, err := healLinuxDesktopAutostart(p, targetExe, statMissing)
		if err != nil || healedAgain {
			t.Fatalf("second run for percent path must be no-op: healed=%v err=%v", healedAgain, err)
		}
	})

	t.Run("foreign_command_is_noop", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=Other\nExec=/usr/bin/custom-launcher --hidden\nX-GNOME-Autostart-enabled=true\n"
		p := writeDesktop(t, orig)
		healed, err := healLinuxDesktopAutostart(p, "/home/alice/new/a4sx-mesh", statMissing)
		if err != nil || healed {
			t.Fatalf("foreign command must not be touched: healed=%v err=%v", healed, err)
		}
	})

	t.Run("disabled_hidden_true_is_noop", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=a4sx Mesh\nExec=/home/alice/old/a4sx-mesh --hidden\nHidden=true\n"
		p := writeDesktop(t, orig)
		healed, err := healLinuxDesktopAutostart(p, "/home/alice/new/a4sx-mesh", statMissing)
		if err != nil || healed {
			t.Fatalf("Hidden=true entry must not be rewritten: healed=%v err=%v", healed, err)
		}
	})

	t.Run("disabled_gnome_autostart_false_is_noop", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=a4sx Mesh\nExec=/home/alice/old/a4sx-mesh --hidden\nX-GNOME-Autostart-enabled=false\n"
		p := writeDesktop(t, orig)
		healed, err := healLinuxDesktopAutostart(p, "/home/alice/new/a4sx-mesh", statMissing)
		if err != nil || healed {
			t.Fatalf("X-GNOME-Autostart-enabled=false must not be rewritten: healed=%v err=%v", healed, err)
		}
	})

	t.Run("already_current_exe_is_noop", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=a4sx Mesh\nExec=/home/alice/app/a4sx-mesh --hidden\nX-GNOME-Autostart-enabled=true\n"
		p := writeDesktop(t, orig)
		healed, err := healLinuxDesktopAutostart(p, "/home/alice/app/a4sx-mesh", statMissing)
		if err != nil || healed {
			t.Fatalf("already-current entry must be no-op: healed=%v err=%v", healed, err)
		}
	})

	t.Run("symlink_desktop_file_is_noop", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=a4sx Mesh\nExec=/home/alice/old/a4sx-mesh --hidden\n"
		realFile := writeDesktop(t, orig)
		linkPath := filepath.Join(t.TempDir(), DesktopAutostartID+".desktop")
		if err := os.Symlink(realFile, linkPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink unavailable on Windows: %v", err)
			}
			t.Fatal(err)
		}
		healed, err := healLinuxDesktopAutostart(linkPath, "/home/alice/new/a4sx-mesh", statMissing)
		if err != nil || healed {
			t.Fatalf("symlink desktop file must be skipped: healed=%v err=%v", healed, err)
		}
	})

	t.Run("heals_stale_appimage_mount_to_appimage_path", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=a4sx Mesh\nExec=/tmp/.mount_a4sx-old/usr/bin/a4sx-mesh --hidden --signin\nX-GNOME-Autostart-enabled=true\n"
		p := writeDesktop(t, orig)
		target := "/home/alice/Applications/a4sx-mesh-0.1.6-x86_64.AppImage"
		healed, err := healLinuxDesktopAutostart(p, target, statMissing)
		if err != nil || !healed {
			t.Fatalf("expected stale mount rewrite to AppImage: healed=%v err=%v", healed, err)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		wantExec := "Exec=" + target + " --hidden --signin"
		if !strings.Contains(string(got), wantExec) {
			t.Fatalf("rewritten desktop file missing %q:\n%s", wantExec, string(got))
		}
	})

	t.Run("heals_moved_appimage_and_ignores_foreign_appimage", func(t *testing.T) {
		orig := "[Desktop Entry]\nType=Application\nName=a4sx Mesh\nExec=/home/alice/Downloads/a4sx-mesh-0.1.5-x86_64.AppImage --hidden --signin\nX-GNOME-Autostart-enabled=true\n"
		p := writeDesktop(t, orig)
		target := "/home/alice/Applications/a4sx-mesh-0.1.6-x86_64.AppImage"
		healed, err := healLinuxDesktopAutostart(p, target, statMissing)
		if err != nil || !healed {
			t.Fatalf("expected moved AppImage rewrite: healed=%v err=%v", healed, err)
		}

		foreign := "[Desktop Entry]\nType=Application\nName=Other\nExec=/home/alice/Downloads/other-1.0.0-x86_64.AppImage --hidden\nX-GNOME-Autostart-enabled=true\n"
		fp := writeDesktop(t, foreign)
		healedForeign, err := healLinuxDesktopAutostart(fp, target, statMissing)
		if err != nil || healedForeign {
			t.Fatalf("foreign AppImage must not be rewritten: healed=%v err=%v", healedForeign, err)
		}
	})

	t.Run("appimage_autostart_write_read_disable_roundtrip", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "autostart", DesktopAutostartID+".desktop")
		imgPath := "/home/alice/My Apps/a4sx-mesh-0.1.6-x86_64.AppImage"
		if err := writeLinuxDesktopAutostart(p, "a4sx Mesh", imgPath, []string{"--hidden", "--signin"}); err != nil {
			t.Fatalf("writeLinuxDesktopAutostart: %v", err)
		}
		enabled, found, err := readLinuxDesktopAutostartStatus(p)
		if err != nil || !enabled || found != p {
			t.Fatalf("readLinuxDesktopAutostartStatus = (%v, %q, %v), want (true, %q, nil)", enabled, found, err, p)
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(got), "/tmp/.mount_") {
			t.Fatalf("autostart desktop file must not contain /tmp/.mount_: %s", string(got))
		}
		if !strings.Contains(string(got), `Exec="/home/alice/My Apps/a4sx-mesh-0.1.6-x86_64.AppImage" --hidden --signin`) {
			t.Fatalf("unexpected Exec line:\n%s", string(got))
		}
		if err := disableLinuxDesktopAutostart(p); err != nil {
			t.Fatalf("disableLinuxDesktopAutostart: %v", err)
		}
		enabledAfter, _, err := readLinuxDesktopAutostartStatus(p)
		if err != nil || enabledAfter {
			t.Fatalf("expected disabled after remove: enabled=%v err=%v", enabledAfter, err)
		}
	})
}

func TestHealDarwinLaunchAgentAutostart(t *testing.T) {
	existingFile := filepath.Join(t.TempDir(), "a4sx-mesh")
	if err := os.WriteFile(existingFile, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	existingFI, err := os.Stat(existingFile)
	if err != nil {
		t.Fatal(err)
	}
	statMissing := func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	statExists := func(string) (os.FileInfo, error) { return existingFI, nil }

	writePlist := func(t *testing.T, body []byte) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), DesktopAutostartID+".plist")
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("missing_plist_is_noop", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), DesktopAutostartID+".plist")
		healed, err := healDarwinLaunchAgentAutostart(p, DesktopAutostartID, "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh", statMissing, nil)
		if err != nil || healed {
			t.Fatalf("missing plist must be no-op: healed=%v err=%v", healed, err)
		}
	})

	t.Run("existing_old_exe_changes_nothing", func(t *testing.T) {
		orig := buildLaunchAgentPlist(DesktopAutostartID, "/Users/alice/Old/a4sx Mesh.app/Contents/MacOS/a4sx-mesh", []string{"--hidden"})
		p := writePlist(t, orig)
		reloaded := 0
		healed, err := healDarwinLaunchAgentAutostart(p, DesktopAutostartID, "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh", statExists, func(string) error {
			reloaded++
			return nil
		})
		if err != nil || healed || reloaded != 0 {
			t.Fatalf("existing old exe must not rewrite plist: healed=%v err=%v reloaded=%d", healed, err, reloaded)
		}
	})

	t.Run("missing_old_exe_rewrites_preserving_args", func(t *testing.T) {
		orig := buildLaunchAgentPlist(DesktopAutostartID, "/Users/alice/Downloads/a4sx Mesh.app/Contents/MacOS/a4sx-mesh", []string{"--hidden"})
		p := writePlist(t, orig)
		reloaded := 0
		newExe := "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh"
		healed, err := healDarwinLaunchAgentAutostart(p, DesktopAutostartID, newExe, statMissing, func(string) error {
			reloaded++
			return nil
		})
		if err != nil || !healed || reloaded != 1 {
			t.Fatalf("expected plist rewrite + reload: healed=%v err=%v reloaded=%d", healed, err, reloaded)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		parsed, ok := parseLaunchAgentPlist(raw)
		if !ok || parsed.label != DesktopAutostartID || len(parsed.programArgs) != 2 || parsed.programArgs[0] != newExe || parsed.programArgs[1] != "--hidden" {
			t.Fatalf("unexpected rewritten plist: ok=%v parsed=%+v\n%s", ok, parsed, string(raw))
		}
	})

	t.Run("foreign_or_disabled_plist_is_noop", func(t *testing.T) {
		foreign := buildLaunchAgentPlist(DesktopAutostartID, "/usr/local/bin/other-app", []string{"--hidden"})
		p1 := writePlist(t, foreign)
		if healed, err := healDarwinLaunchAgentAutostart(p1, DesktopAutostartID, "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh", statMissing, nil); err != nil || healed {
			t.Fatalf("foreign plist must be no-op: healed=%v err=%v", healed, err)
		}

		disabled := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>a4sx-mesh</string>
  <key>ProgramArguments</key><array><string>/old/a4sx-mesh</string><string>--hidden</string></array>
  <key>RunAtLoad</key><true/>
  <key>Disabled</key><true/>
</dict></plist>`)
		p2 := writePlist(t, disabled)
		if healed, err := healDarwinLaunchAgentAutostart(p2, DesktopAutostartID, "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh", statMissing, nil); err != nil || healed {
			t.Fatalf("Disabled=true plist must be no-op: healed=%v err=%v", healed, err)
		}
	})

	t.Run("already_current_exe_is_noop", func(t *testing.T) {
		cur := "/Applications/a4sx Mesh.app/Contents/MacOS/a4sx-mesh"
		p := writePlist(t, buildLaunchAgentPlist(DesktopAutostartID, cur, []string{"--hidden"}))
		if healed, err := healDarwinLaunchAgentAutostart(p, DesktopAutostartID, cur, statMissing, nil); err != nil || healed {
			t.Fatalf("already-current plist must be no-op: healed=%v err=%v", healed, err)
		}
	})

	t.Run("ephemeral_dmg_or_apptranslocation_target_is_noop", func(t *testing.T) {
		orig := buildLaunchAgentPlist(DesktopAutostartID, "/Users/alice/Downloads/a4sx Mesh.app/Contents/MacOS/a4sx-mesh", []string{"--hidden"})
		p := writePlist(t, orig)
		reloaded := 0
		reloadFn := func(string) error { reloaded++; return nil }
		for _, badTarget := range []string{
			"/Volumes/a4sx Mesh/a4sx Mesh.app/Contents/MacOS/a4sx-mesh",
			"/private/var/folders/aa/bb/T/AppTranslocation/1234/d/a4sx Mesh.app/Contents/MacOS/a4sx-mesh",
		} {
			healed, err := healDarwinLaunchAgentAutostart(p, DesktopAutostartID, badTarget, statMissing, reloadFn)
			if err != nil || healed || reloaded != 0 {
				t.Fatalf("ephemeral target %q must not rewrite plist: healed=%v err=%v reloaded=%d", badTarget, healed, err, reloaded)
			}
		}
	})
}

func TestDarwinLaunchctlReloadCommands(t *testing.T) {
	if darwinLaunchctlPath != "/bin/launchctl" {
		t.Fatalf("darwinLaunchctlPath = %q, want /bin/launchctl", darwinLaunchctlPath)
	}
	const plist = "/Users/alice/Library/LaunchAgents/a4sx-mesh.plist"
	cmds := darwinLaunchctlReloadCommands(501, DesktopAutostartID, plist)
	if strings.Join(cmds[0], " ") != "bootout gui/501/a4sx-mesh" {
		t.Fatalf("bootout argv = %q, want [bootout gui/501/a4sx-mesh]", cmds[0])
	}
	if strings.Join(cmds[1], " ") != "bootstrap gui/501 "+plist {
		t.Fatalf("bootstrap argv = %q, want [bootstrap gui/501 %s]", cmds[1], plist)
	}
}
