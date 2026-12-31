package main

import (
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestCand8gOpenAgainEnabledForOS(t *testing.T) {
	cases := []struct {
		goos string
		val  string
		want bool
	}{
		{"windows", "", true},
		{"windows", "1", true},
		{"windows", "0", false},
		{"windows", "other", true},
		{"darwin", "", false},
		{"darwin", "1", true},
		{"darwin", "0", false},
		{"darwin", "other", false},
		{"linux", "", false},
		{"linux", "1", true},
		{"linux", "0", false},
		{"linux", "other", false},
	}
	for _, tc := range cases {
		t.Setenv(tryOpenAgainEnv, tc.val)
		if got := openAgainEnabledFor(tc.goos); got != tc.want {
			t.Errorf("openAgainEnabledFor(%q) with %s=%q = %v, want %v", tc.goos, tryOpenAgainEnv, tc.val, got, tc.want)
		}
	}
}

func TestCand8gOpenAgainStoredTickDarwinOffWindowsOn(t *testing.T) {
	run := func(t *testing.T, goos string) (avail bool, opened []string) {
		t.Helper()
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		t.Setenv("HOME", t.TempDir())
		t.Setenv(tryOpenAgainEnv, "")

		const cellID = "ins_00000000000000b2"
		againStore(t, "beta", cellID, "")
		againBind(t, "sess-beta-1", "beta", cellID, cli.ClaudeDesktopHarness)

		now := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		fake := &againFake{}

		// Pre-save a tick on disk before the app starts.
		seed := openagain.New(cli.StateA4sx(), cli.StateHome(), fake, clock)
		if err := seed.SetChoice(true, []string{cellID}, map[string]string{}); err != nil {
			t.Fatalf("seed SetChoice: %v", err)
		}

		ui := newUI(status.Amdx{}, nil, false)
		if openAgainEnabledFor(goos) {
			ui.again = &againUI{
				engine:    openagain.New(cli.StateA4sx(), cli.StateHome(), fake, clock),
				atSignIn:  func() map[string]any { return map[string]any{"enabled": true} },
				setSignIn: func(bool) status.WatchdogStatus { return status.WatchdogStatus{} },
				entry:     func() (status.SignInEntry, error) { return status.SignInFine, nil },
			}
		}

		v := ui.OpenAgain()
		if ui.again != nil {
			// Advance past the initial open-again grace period so the stand-in gets the order to open.
			ui.again.engine.Tick()
			now = now.Add(5 * time.Minute)
			ui.again.engine.Tick()
		}
		ui.SaveOpenAgain([]AgainPick{{Cell: cellID}})
		ui.OpenAgainNow(cellID)
		return v.Available, fake.opened
	}

	darwinAvail, darwinOpened := run(t, "darwin")
	if darwinAvail {
		t.Fatalf("darwin default: expected OpenAgain().Available == false, got true")
	}
	if len(darwinOpened) != 0 {
		t.Fatalf("darwin default: expected nothing opened, got %v", darwinOpened)
	}

	winAvail, winOpened := run(t, "windows")
	if !winAvail {
		t.Fatalf("windows default: expected OpenAgain().Available == true, got false")
	}
	if len(winOpened) == 0 {
		t.Fatalf("windows default control: expected stand-in to receive open order, got none")
	}
}
