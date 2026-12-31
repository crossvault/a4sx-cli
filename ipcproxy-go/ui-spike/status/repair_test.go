package status

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
)

func TestClassifyFaultsAll20(t *testing.T) {
	// Verify all 20 faults classify cleanly with expected mode counts (3 auto, 7 one_click, 10 guidance).
	cases := []struct {
		name     string
		summary  *supportbundle.Summary
		ctx      FaultContext
		wantID   int
		wantMode RepairMode
	}{
		// Auto (3): #9, #15, #19
		{"#9 port_in_use", &supportbundle.Summary{ErrorsSummary: supportbundle.ErrorsSummary{PortConflictDetected: true}}, FaultContext{}, 9, RepairModeAuto},
		{"#15 space_non_ascii", nil, FaultContext{SpaceOrNonASCIIWindowsUser: true}, 15, RepairModeAuto},
		{"#19 rollback", nil, FaultContext{RollbackNotice: &RollbackNotice{Message: "ok"}}, 19, RepairModeAuto},
		// One-click (7): #1, #7, #8, #11, #16, #17, #18
		{"#1 auth_expired", nil, FaultContext{AuthExpired: true}, 1, RepairModeOneClick},
		{"#7 missing_cli self", nil, FaultContext{MissingCLINotice: &MissingCLINotice{CanInstallFromSelf: true}}, 7, RepairModeOneClick},
		{"#8 corrupt_cells", nil, FaultContext{CorruptCellsJSON: true}, 8, RepairModeOneClick},
		{"#11 wake_brake", nil, FaultContext{WakeBrakeActive: true}, 11, RepairModeOneClick},
		{"#16 folder_perms", nil, FaultContext{FolderPermissionsBroken: true}, 16, RepairModeOneClick},
		{"#17 autostart_off", nil, FaultContext{AutostartOtherOrOff: true, WatchdogOff: true}, 17, RepairModeOneClick},
		{"#18 crash_loop", nil, FaultContext{CrashLoop: true, HelpMeBundleEnabled: true}, 18, RepairModeOneClick},
		// Guidance (10): #2, #3, #4, #5, #6, #10, #12, #13, #14, #20
		{"#2 wv2_missing", &supportbundle.Summary{Versions: supportbundle.VersionsInfo{WebView2Status: "missing"}}, FaultContext{}, 2, RepairModeGuidance},
		{"#3 wv2_old", &supportbundle.Summary{Versions: supportbundle.VersionsInfo{WebView2Status: "unsupported"}}, FaultContext{}, 3, RepairModeGuidance},
		{"#4 firewall", &supportbundle.Summary{ErrorsSummary: supportbundle.ErrorsSummary{LastInternalErrorClass: supportbundle.ErrTimeout}}, FaultContext{}, 4, RepairModeGuidance},
		{"#5 proxy_407", &supportbundle.Summary{ErrorsSummary: supportbundle.ErrorsSummary{LastInternalErrorClass: supportbundle.ErrProxyAuthRequired}}, FaultContext{}, 5, RepairModeGuidance},
		{"#6 tls", &supportbundle.Summary{ErrorsSummary: supportbundle.ErrorsSummary{LastInternalErrorClass: supportbundle.ErrTLSError}}, FaultContext{}, 6, RepairModeGuidance},
		{"#10 opencode", nil, FaultContext{OpenCodeOutdated: true, OpenCodePluginMissing: true, PluginMutatorsEnabled: false}, 10, RepairModeGuidance},
		{"#12 disk_full", &supportbundle.Summary{Environment: supportbundle.EnvironmentInfo{DiskLow: true}}, FaultContext{}, 12, RepairModeGuidance},
		{"#13 manifest", nil, FaultContext{CorruptManifest: true}, 13, RepairModeGuidance},
		{"#14 clock_skew", &supportbundle.Summary{ErrorsSummary: supportbundle.ErrorsSummary{ClockSkewDetected: true}}, FaultContext{}, 14, RepairModeGuidance},
		{"#20 push_env", nil, FaultContext{PushEnvMissingCell: "cell01"}, 20, RepairModeGuidance},
	}

	seen := map[int]RepairMode{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantID == 11 && !CellWakingUIEnabled {
				t.Skip("switched off in 0.1.8")
			}
			cards := ClassifyFaults(tc.summary, tc.ctx)
			var found *RepairCard
			for i := range cards {
				if cards[i].FaultID == tc.wantID {
					found = &cards[i]
					break
				}
			}
			if found == nil {
				t.Fatalf("missing fault #%d in %+v", tc.wantID, cards)
			}
			if found.Mode != tc.wantMode {
				t.Fatalf("fault #%d mode = %q, want %q", tc.wantID, found.Mode, tc.wantMode)
			}
			seen[tc.wantID] = found.Mode
		})
	}
	wantTotal, wantOneClick := 20, 7
	if !CellWakingUIEnabled {
		wantTotal, wantOneClick = 19, 6
	}
	if len(seen) != wantTotal {
		t.Fatalf("covered %d faults, want %d", len(seen), wantTotal)
	}
	counts := map[RepairMode]int{}
	for _, m := range seen {
		counts[m]++
	}
	if counts[RepairModeAuto] != 3 || counts[RepairModeOneClick] != wantOneClick || counts[RepairModeGuidance] != 10 {
		t.Fatalf("mode counts = %+v, want auto=3 one_click=%d guidance=10", counts, wantOneClick)
	}

	// OpenCode plugin mutator ON -> InstallPlugin action; OFF -> Copy install command.
	offCards := ClassifyFaults(nil, FaultContext{OpenCodePluginMissing: true, PluginMutatorsEnabled: false})
	if offCards[0].Actions[1].Kind != "copy" || offCards[0].Actions[1].Target != "a4sx plugin install opencode" {
		t.Fatalf("expected copy fallback when mutators off, got %+v", offCards[0].Actions)
	}
	onCards := ClassifyFaults(nil, FaultContext{OpenCodePluginMissing: true, PluginMutatorsEnabled: true})
	if onCards[0].Actions[1].Kind != "rpc" || onCards[0].Actions[1].Target != "InstallPlugin" {
		t.Fatalf("expected InstallPlugin rpc when mutators on, got %+v", onCards[0].Actions)
	}
}

func TestResetCorruptCellsJSON(t *testing.T) {
	origNow := repairNowFn
	repairNowFn = func() time.Time { return time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC) }
	t.Cleanup(func() { repairNowFn = origNow })

	dir := t.TempDir()
	// 1. Missing file -> refused.
	if res := ResetCorruptCellsJSON(dir); res.OK || res.Error != "not_found" {
		t.Fatalf("missing file: got %+v, want not_found error", res)
	}

	// 2. Valid JSON -> refused and untouched.
	cellsPath := filepath.Join(dir, "cells.json")
	valid := []byte(`{"v":1,"cells":[]}` + "\n")
	if err := os.WriteFile(cellsPath, valid, 0o600); err != nil {
		t.Fatal(err)
	}
	if res := ResetCorruptCellsJSON(dir); res.OK || res.Error != "valid_json" {
		t.Fatalf("valid JSON: got %+v, want valid_json error", res)
	}
	after, _ := os.ReadFile(cellsPath)
	if !bytes.Equal(after, valid) {
		t.Fatalf("valid cells.json was modified: %q", after)
	}

	// 3. Corrupt JSON -> backed up losslessly and replaced with "{}\n".
	corrupt := []byte("{broken json")
	if err := os.WriteFile(cellsPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	res := ResetCorruptCellsJSON(dir)
	if !res.OK {
		t.Fatalf("corrupt reset failed: %+v", res)
	}
	backupName, _ := res.Data["backup_name"].(string)
	if backupName != "cells.json.corrupt-20261225-123000" {
		t.Fatalf("unexpected backup_name: %q", backupName)
	}
	gotBackup, err := os.ReadFile(filepath.Join(dir, backupName))
	if err != nil || !bytes.Equal(gotBackup, corrupt) {
		t.Fatalf("backup mismatch: err=%v got=%q", err, gotBackup)
	}
	newBytes, err := os.ReadFile(cellsPath)
	if err != nil || !json.Valid(newBytes) || string(newBytes) != "{}\n" {
		t.Fatalf("reset file mismatch: err=%v got=%q", err, newBytes)
	}

	// 4. Calling again on now-valid file is idempotent/refused.
	if res2 := ResetCorruptCellsJSON(dir); res2.OK || res2.Error != "valid_json" {
		t.Fatalf("second call should refuse valid JSON: %+v", res2)
	}

	// 5. Collision-safe backup suffix when same timestamp already exists.
	if err := os.WriteFile(cellsPath, []byte("corrupt2"), 0o600); err != nil {
		t.Fatal(err)
	}
	res3 := ResetCorruptCellsJSON(dir)
	if !res3.OK || res3.Data["backup_name"] != "cells.json.corrupt-20261225-123000-2" {
		t.Fatalf("collision backup mismatch: %+v", res3)
	}

	// 6. Symlink refused (skip if OS disallows unprivileged symlink creation).
	_ = os.Remove(cellsPath)
	outside := filepath.Join(t.TempDir(), "outside.json")
	_ = os.WriteFile(outside, []byte("nope"), 0o600)
	if err := os.Symlink(outside, cellsPath); err == nil {
		if res4 := ResetCorruptCellsJSON(dir); res4.OK || res4.Error != "unsafe_file" {
			t.Fatalf("symlink should be refused: %+v", res4)
		}
	}
}

func TestFixFolderPermissions(t *testing.T) {
	stateDir := t.TempDir()
	cfgDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(stateDir, "agents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(stateDir, "agents"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "amdx.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := FixFolderPermissions(stateDir, cfgDir)
	if !res.OK {
		t.Fatalf("FixFolderPermissions failed: %+v", res)
	}
	if runtime.GOOS != "windows" {
		if !strings.Contains(res.Summary, "could change files in it until now") {
			t.Fatalf("expected app FixFolderPermissions to surface worst-severity writable notice, got %q", res.Summary)
		}
		raw, err := os.ReadFile(filepath.Join(stateDir, "folder-perm-notices.json"))
		if err != nil {
			t.Fatalf("expected notice state file after FixFolderPermissions: %v", err)
		}
		if !strings.Contains(string(raw), `"shown": true`) {
			t.Fatalf("expected shown:true in notice state file, got %s", string(raw))
		}
	}
	// Relative path must be refused.
	if res := FixFolderPermissions("relative/path", ""); res.OK || res.Error != "invalid_dir" {
		t.Fatalf("relative path should fail: %+v", res)
	}
	// Empty paths refused.
	if res := FixFolderPermissions("", ""); res.OK || res.Error != "missing_dir" {
		t.Fatalf("empty paths should fail: %+v", res)
	}
	// Symlink inside tree refused (skip if OS disallows unprivileged symlink creation).
	outside := t.TempDir()
	link := filepath.Join(stateDir, "link")
	if err := os.Symlink(outside, link); err == nil {
		if res := FixFolderPermissions(stateDir, ""); res.OK {
			t.Fatalf("symlink should be refused: %+v", res)
		}
	}
}

func TestFixFolderPermissionsMarksOnlyDisplayedNoticeShown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX-only")
	}
	stateDir := t.TempDir()
	cfgDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	res := FixFolderPermissions(stateDir, cfgDir)
	if !res.OK {
		t.Fatalf("FixFolderPermissions failed: %+v", res)
	}
	if !strings.Contains(res.Summary, stateDir) || !strings.Contains(res.Summary, "could change files in it until now") {
		t.Fatalf("expected summary for writable stateDir, got %q", res.Summary)
	}
	raw, err := os.ReadFile(filepath.Join(stateDir, "folder-perm-notices.json"))
	if err != nil {
		t.Fatalf("read notice file: %v", err)
	}
	var records map[string]struct {
		Finding string `json:"finding"`
		Shown   bool   `json:"shown"`
	}
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatalf("unmarshal notice file: %v", err)
	}
	stRec, ok := records[stateDir]
	if !ok || !stRec.Shown {
		t.Fatalf("displayed stateDir must be marked shown:true, got %+v (all=%+v)", stRec, records)
	}
	cfgRec, ok := records[cfgDir]
	if !ok || cfgRec.Shown {
		t.Fatalf("undisplayed cfgDir must remain shown:false, got %+v (all=%+v)", cfgRec, records)
	}
}

func TestFixFolderPermissionsNamesBothWritableSubdirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX folder-perm notice test")
	}
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	cfgDir := filepath.Join(root, "cfg")
	keysDir := filepath.Join(stateDir, "keys")
	agentsDir := filepath.Join(stateDir, "agents")
	for _, d := range []string{stateDir, cfgDir, keysDir, agentsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keysDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(agentsDir, 0o777); err != nil {
		t.Fatal(err)
	}
	res := FixFolderPermissions(stateDir, cfgDir)
	if !res.OK {
		t.Fatalf("FixFolderPermissions failed: %+v", res)
	}
	if !strings.Contains(res.Summary, keysDir) || !strings.Contains(res.Summary, agentsDir) {
		t.Fatalf("FixFolderPermissions summary must name both keys and agents, got %q", res.Summary)
	}
	raw, err := os.ReadFile(filepath.Join(stateDir, "folder-perm-notices.json"))
	if err != nil {
		t.Fatalf("read notice file: %v", err)
	}
	var records map[string]struct {
		Finding string `json:"finding"`
		Shown   bool   `json:"shown"`
	}
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatalf("unmarshal notice file: %v", err)
	}
	if !records[keysDir].Shown || !records[agentsDir].Shown {
		t.Fatalf("both keys and agents must be marked shown:true, got %+v", records)
	}
}

func TestOpenOSSettingsAllowlist(t *testing.T) {
	origOpen := openOSSettingsURLFn
	origGOOS := repairGOOSFn
	t.Cleanup(func() {
		openOSSettingsURLFn = origOpen
		repairGOOSFn = origGOOS
	})

	var opened []string
	openOSSettingsURLFn = func(u string) error {
		opened = append(opened, u)
		return nil
	}
	repairGOOSFn = func() string { return "windows" }

	for _, bad := range []string{"", "windowsdefender", "ms-settings:windowsdefender", "https://example.com", "network-proxy;calc", "../storage"} {
		if res := OpenOSSettings(bad); res.OK || res.Error != "invalid_settings_target" {
			t.Fatalf("bad target %q accepted: %+v", bad, res)
		}
	}
	if len(opened) != 0 {
		t.Fatalf("bad targets must not invoke opener: %v", opened)
	}

	for _, okKey := range []string{"network-proxy", "storage", "date-time"} {
		if res := OpenOSSettings(okKey); !res.OK {
			t.Fatalf("windows %q failed: %+v", okKey, res)
		}
	}
	if len(opened) != 3 ||
		opened[0] != "ms-settings:network-proxy" ||
		opened[1] != "ms-settings:storagesense" ||
		opened[2] != "ms-settings:dateandtime" {
		t.Fatalf("unexpected windows URIs: %v", opened)
	}

	opened = nil
	repairGOOSFn = func() string { return "darwin" }
	if res := OpenOSSettings("storage"); !res.OK || len(opened) != 1 {
		t.Fatalf("darwin storage failed: res=%+v opened=%v", res, opened)
	}

	opened = nil
	repairGOOSFn = func() string { return "linux" }
	if res := OpenOSSettings("date-time"); res.OK || !res.Unavailable || len(opened) != 0 {
		t.Fatalf("linux date-time should return honest unavailable guidance: res=%+v opened=%v", res, opened)
	}

	repairGOOSFn = func() string { return "windows" }
	openOSSettingsURLFn = func(string) error { return errors.New(`boom C:\Users\secret\cmd.exe`) }
	if res := OpenOSSettings("network-proxy"); res.OK || res.Error != string(supportbundle.ErrUnknown) {
		t.Fatalf("opener error must fail closed with error class, got: %+v", res)
	}
}

func TestDetectCellsJSONAndManifestStatus(t *testing.T) {
	if got := DetectCellsJSONStatus(""); got != "unknown" {
		t.Fatalf("empty stateDir = %q, want unknown", got)
	}
	stateDir := t.TempDir()
	if got := DetectCellsJSONStatus(stateDir); got != "missing" {
		t.Fatalf("missing cells.json = %q, want missing", got)
	}
	cellsPath := filepath.Join(stateDir, "cells.json")
	if err := os.WriteFile(cellsPath, []byte(`{"cells":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DetectCellsJSONStatus(stateDir); got != "ok" {
		t.Fatalf("valid cells.json = %q, want ok", got)
	}
	if err := os.WriteFile(cellsPath, []byte(`{bad json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DetectCellsJSONStatus(stateDir); got != "corrupt" {
		t.Fatalf("corrupt cells.json = %q, want corrupt", got)
	}

	_ = os.Remove(cellsPath)
	outside := filepath.Join(t.TempDir(), "outside.json")
	_ = os.WriteFile(outside, []byte(`{bad`), 0o600)
	if err := os.Symlink(outside, cellsPath); err == nil {
		if got := DetectCellsJSONStatus(stateDir); got != "unknown" {
			t.Fatalf("symlink cells.json = %q, want unknown", got)
		}
	}

	if _, got := DetectManifestStatus(""); got != "unknown" {
		t.Fatalf("empty installDir = %q, want unknown", got)
	}
	installDir := t.TempDir()
	if _, got := DetectManifestStatus(installDir); got != "exe_missing" {
		t.Fatalf("empty installDir = %q, want exe_missing", got)
	}

	manifestPath := filepath.Join(installDir, "install-manifest.json")
	if err := os.WriteFile(manifestPath, []byte("{corrupt manifest"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, got := DetectManifestStatus(installDir); got != "corrupt" {
		t.Fatalf("corrupt manifest = %q, want corrupt", got)
	}
	_ = os.Remove(manifestPath)
	if err := os.Symlink(outside, manifestPath); err == nil {
		if _, got := DetectManifestStatus(installDir); got != "missing" {
			t.Fatalf("symlink manifest = %q, want missing (refused)", got)
		}
	}
}

func TestSelfRepairEnabledDefaultOnOptOutZero(t *testing.T) {
	t.Setenv(EnvSelfRepair, "")
	if !SelfRepairEnabled() {
		t.Fatal("SelfRepairEnabled() must default to true when A4SX_SELF_REPAIR is unset")
	}
	for _, off := range []string{"0", "false", "no", "off"} {
		t.Setenv(EnvSelfRepair, off)
		if SelfRepairEnabled() {
			t.Fatalf("SelfRepairEnabled() = true for A4SX_SELF_REPAIR=%q, want false", off)
		}
	}
	t.Setenv(EnvSelfRepair, "1")
	if !SelfRepairEnabled() {
		t.Fatal("SelfRepairEnabled() = false for A4SX_SELF_REPAIR=1, want true")
	}
}

func TestCheckFolderPrivacy(t *testing.T) {
	// Empty and non-existent dirs report OK (nothing exposed to tighten).
	if got := CheckFolderPrivacy("", ""); !got.StateDirOK || !got.ConfigDirOK || len(got.IssueCodes) != 0 {
		t.Fatalf("empty dirs should be ok: %+v", got)
	}
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if got := CheckFolderPrivacy(missing, missing); !got.StateDirOK || !got.ConfigDirOK || len(got.IssueCodes) != 0 {
		t.Fatalf("missing dirs should be ok: %+v", got)
	}

	// Non-absolute path fails closed with privacy-safe issue code (no path leak).
	if got := CheckFolderPrivacy("relative/state", ""); got.StateDirOK || !got.ConfigDirOK || len(got.IssueCodes) != 1 || got.IssueCodes[0] != "state_invalid_dir" {
		t.Fatalf("relative state dir: got %+v, want state_invalid_dir", got)
	}

	// Regular file instead of directory fails closed.
	f := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := CheckFolderPrivacy("", f); !got.StateDirOK || got.ConfigDirOK || len(got.IssueCodes) != 1 || got.IssueCodes[0] != "config_not_a_dir" {
		t.Fatalf("regular file as config dir: got %+v, want config_not_a_dir", got)
	}

	// Symlink fails closed (skip if OS disallows unprivileged symlink creation).
	outside := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(outside, link); err == nil {
		if got := CheckFolderPrivacy(link, ""); got.StateDirOK || len(got.IssueCodes) != 1 || got.IssueCodes[0] != "state_symlink_found" {
			t.Fatalf("symlink state dir: got %+v, want state_symlink_found", got)
		}
	}
}

func TestIsOpenCodeVersionOutdated(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"", false},
		{"unknown", false},
		{"abc.def", false},
		{"999999999.0", false},
		{"0.9.1", true},
		{"1.0.0", true},
		{"v1.9.9", true},
		{"opencode 1.4.2", true},
		{"v2.0.0", false},
		{"2.6.7", false},
		{"opencode 2.6.7", false},
		{"3.1.0", false},
	}
	for _, tc := range cases {
		if got := IsOpenCodeVersionOutdated(tc.ver); got != tc.want {
			t.Errorf("IsOpenCodeVersionOutdated(%q) = %v, want %v", tc.ver, got, tc.want)
		}
	}
}

func TestDetectCrashLoopFromHistogram(t *testing.T) {
	if DetectCrashLoopFromHistogram(supportbundle.ProxyLogHistogram{}) {
		t.Fatal("empty histogram should not report crash loop")
	}
	below := supportbundle.ProxyLogHistogram{
		Events: map[string]supportbundle.EventBucket{
			"a4sx-proxy-start": {Count: 3, LastSeenBucket: "<5m"},
		},
	}
	if DetectCrashLoopFromHistogram(below) {
		t.Fatal("3 recent starts should not report crash loop")
	}
	old := supportbundle.ProxyLogHistogram{
		Events: map[string]supportbundle.EventBucket{
			"a4sx-proxy-start": {Count: 10, LastSeenBucket: ">=24h"},
		},
	}
	if DetectCrashLoopFromHistogram(old) {
		t.Fatal("old starts (>=24h) should not report crash loop")
	}
	loop := supportbundle.ProxyLogHistogram{
		Events: map[string]supportbundle.EventBucket{
			"a4sx-proxy-start": {Count: 2, LastSeenBucket: "<5m"},
			"start":            {Count: 2, LastSeenBucket: "<1h"},
		},
	}
	if !DetectCrashLoopFromHistogram(loop) {
		t.Fatal("4 combined recent starts should report crash loop")
	}
}

func TestRollbackNoticeUsesApprovedCopy(t *testing.T) {
	want := FormatRollbackNoticeMessage("1.2.3", "1.2.2")
	cards := ClassifyFaults(nil, FaultContext{
		RollbackNotice: &RollbackNotice{
			TargetVersion: "1.2.3",
			PrevVersion:   "1.2.2",
			Message:       want,
		},
	})
	if len(cards) != 1 || cards[0].FaultID != 19 {
		t.Fatalf("expected single fault #19 card, got %+v", cards)
	}
	if cards[0].Message != want {
		t.Fatalf("rollback message = %q, want %q", cards[0].Message, want)
	}
}

func TestPushEnvMissingCardCopyAndCommand(t *testing.T) {
	cards := ClassifyFaults(nil, FaultContext{PushEnvMissingCell: "cell01"})
	if len(cards) != 1 || cards[0].FaultID != 20 {
		t.Fatalf("expected fault #20 card, got %+v", cards)
	}
	if len(cards[0].Actions) != 1 || cards[0].Actions[0].Kind != "copy" || cards[0].Actions[0].Target != "a4sx cell attach --as cell01" {
		t.Fatalf("unexpected actions: %+v", cards[0].Actions)
	}

	s := &supportbundle.Summary{CellsSummary: supportbundle.CellsSummary{PushEnvMissingCount: 2}}
	s.HostServices.FolderPrivacy.StateDirOK = true
	s.HostServices.FolderPrivacy.ConfigDirOK = true
	cardsNoName := ClassifyFaults(s, FaultContext{PushEnvMissingCell: "../bad"})
	if len(cardsNoName) != 1 || cardsNoName[0].FaultID != 20 {
		t.Fatalf("expected fault #20 card without valid name, got %+v", cardsNoName)
	}
	if len(cardsNoName[0].Actions) != 0 {
		t.Fatalf("invalid cell name must not emit copy command: %+v", cardsNoName[0].Actions)
	}
}

func TestOpenStateFolderActionTargets(t *testing.T) {
	s := &supportbundle.Summary{
		CellsSummary: supportbundle.CellsSummary{CellsJSONStatus: "corrupt"},
		Environment:  supportbundle.EnvironmentInfo{DiskLow: true},
	}
	cards := ClassifyFaults(s, FaultContext{CorruptCellsJSON: true})
	checked := map[int]bool{}
	for _, c := range cards {
		if c.FaultID != 8 && c.FaultID != 12 {
			continue
		}
		for _, a := range c.Actions {
			if a.Label == "Open state folder" {
				if a.Target != "OpenStateFolder" {
					t.Errorf("fault #%d Open state folder target = %q, want OpenStateFolder", c.FaultID, a.Target)
				}
				checked[c.FaultID] = true
			}
		}
	}
	if !checked[8] || !checked[12] {
		t.Fatalf("expected Open state folder action on faults #8 and #12, got %+v", checked)
	}
}
