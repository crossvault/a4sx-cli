package status

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAntigravityWakeModeByOS(t *testing.T) {
	cases := []struct {
		goos string
		want string
	}{
		{"windows", WakeModeAuto},
		{"linux", WakeModeAuto},
		{"darwin", WakeModePullOnly},
		{"freebsd", WakeModePullOnly},
	}
	for _, tc := range cases {
		t.Run(tc.goos, func(t *testing.T) {
			tmp := t.TempDir()
			det := &HarnessDetector{
				GOOS:          tc.goos,
				HomeDir:       filepath.Join(tmp, "home"),
				A4SXDir:       filepath.Join(tmp, "a4sx"),
				Getenv:        func(string) string { return "" },
				IsElevated:    func() bool { return false },
				Stat:          func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
				LookPath:      func(string) (string, error) { return "", errors.New("not found") },
				StorePackages: func() ([]string, error) { return nil, nil },
			}
			var found *HarnessInfo
			for _, h := range det.Get(context.Background(), true) {
				if h.ID == "antigravity" {
					hc := h
					found = &hc
					break
				}
			}
			if found == nil {
				t.Fatal("missing antigravity harness from HarnessDetector.Get")
			}
			if found.WakeMode != tc.want {
				t.Errorf("probeAntigravity(%s) WakeMode = %q, want %q", tc.goos, found.WakeMode, tc.want)
			}
		})
	}

	wantCurrent := WakeModePullOnly
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		wantCurrent = WakeModeAuto
	}
	if got := HarnessWakeMode("antigravity"); got != wantCurrent {
		t.Errorf("HarnessWakeMode(\"antigravity\") on %s = %q, want %q", runtime.GOOS, got, wantCurrent)
	}
	if got := HarnessWakeMode("agy-attach"); got != wantCurrent {
		t.Errorf("HarnessWakeMode(\"agy-attach\") on %s = %q, want %q", runtime.GOOS, got, wantCurrent)
	}
}
