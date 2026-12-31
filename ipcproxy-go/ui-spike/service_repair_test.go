package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestRepairCardsFolderPrivacyNotHardcoded(t *testing.T) {
	origEnabled := selfRepairEnabledFn
	origCheck := checkFolderPrivacyFn
	t.Cleanup(func() {
		selfRepairEnabledFn = origEnabled
		checkFolderPrivacyFn = origCheck
	})

	selfRepairEnabledFn = func() bool { return true }
	u := &UI{
		prefsDir: t.TempDir(),
		snap:     &status.Snapshot{Errors: map[string]string{}},
	}

	hasFault16 := func(cards []status.RepairCard) bool {
		for _, c := range cards {
			if c.FaultID == 16 && c.Code == "folder_permissions_broken" {
				return true
			}
		}
		return false
	}

	checkFolderPrivacyFn = func(stateDir, configDir string) supportbundle.FolderPrivacySummary {
		return supportbundle.FolderPrivacySummary{
			StateDirOK:  false,
			ConfigDirOK: true,
			IssueCodes:  []string{"state_too_open"},
		}
	}
	if !hasFault16(u.RepairCards()) {
		t.Fatalf("expected fault #16 when checkFolderPrivacyFn reports state dir too open")
	}

	checkFolderPrivacyFn = func(stateDir, configDir string) supportbundle.FolderPrivacySummary {
		return supportbundle.FolderPrivacySummary{
			StateDirOK:  true,
			ConfigDirOK: true,
		}
	}
	if hasFault16(u.RepairCards()) {
		t.Fatalf("did not expect fault #16 when checkFolderPrivacyFn reports both dirs OK")
	}
}

func TestRepairCardsWiresDiskLowClockSkewOpenCodeCrashLoop(t *testing.T) {
	origEnabled := selfRepairEnabledFn
	origPrivacy := checkFolderPrivacyFn
	origDisk := diskFreeMBFn
	origScan := scanProxyLogsFn
	origNow := repairCardsNowFn
	t.Cleanup(func() {
		selfRepairEnabledFn = origEnabled
		checkFolderPrivacyFn = origPrivacy
		diskFreeMBFn = origDisk
		scanProxyLogsFn = origScan
		repairCardsNowFn = origNow
	})

	selfRepairEnabledFn = func() bool { return true }
	checkFolderPrivacyFn = func(string, string) supportbundle.FolderPrivacySummary {
		return supportbundle.FolderPrivacySummary{StateDirOK: true, ConfigDirOK: true}
	}
	repairCardsNowFn = func() time.Time { return time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC) }

	stateDir := t.TempDir()
	logDir := filepath.Join(stateDir, "agents", "cell01", "state")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logDir, "proxy.log"), []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	diskFreeMBFn = func(string) (int64, bool) { return 250, true }
	scanProxyLogsFn = func([]string, time.Time) supportbundle.ProxyLogHistogram {
		return supportbundle.ProxyLogHistogram{
			Events: map[string]supportbundle.EventBucket{
				"mesh_clock_skew":  {Count: 1, LastSeenBucket: "<5m"},
				"a4sx-proxy-start": {Count: status.CrashLoopStartThreshold, LastSeenBucket: "<5m"},
			},
			ErrorReasonCodes: map[supportbundle.ErrorClass]int{},
		}
	}

	u := &UI{
		prefsDir:           stateDir,
		installManifestDir: t.TempDir(),
		snap: &status.Snapshot{
			Errors: map[string]string{},
			HostSetup: &status.HostSetup{
				Harnesses: []status.HarnessInfo{
					{ID: "opencode", Installed: true, PluginInstalled: true, Version: "v1.9.0"},
				},
			},
		},
	}

	got := map[int]bool{}
	for _, c := range u.RepairCards() {
		got[c.FaultID] = true
	}
	for _, id := range []int{10, 12, 14, 18} {
		if !got[id] {
			t.Errorf("expected fault #%d to be wired into UI.RepairCards(), got %+v", id, got)
		}
	}
}

func TestOpenStateFolderGatedBySelfRepair(t *testing.T) {
	origEnabled := selfRepairEnabledFn
	t.Cleanup(func() { selfRepairEnabledFn = origEnabled })

	selfRepairEnabledFn = func() bool { return false }
	u := &UI{prefsDir: t.TempDir()}
	res := u.OpenStateFolder()
	if res.Status != status.ActionStatusUnavailable || !res.Unavailable {
		t.Fatalf("expected unavailable when self-repair disabled, got %+v", res)
	}
}
