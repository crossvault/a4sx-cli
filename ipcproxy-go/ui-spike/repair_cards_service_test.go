package main

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestRepairCardsWiresWakeBrakeFromSnapshot(t *testing.T) {
	if !status.CellWakingUIEnabled { t.Skip("switched off in 0.1.8") }
	origSelf := selfRepairEnabledFn
	t.Cleanup(func() { selfRepairEnabledFn = origSelf })

	u := &UI{
		prefsDir:           t.TempDir(),
		installManifestDir: t.TempDir(),
		snap: &status.Snapshot{
			Proxies: map[string]status.ProxyStatus{
				"cell01": {
					Cell: "cell01",
					WakeBrake: &status.WakeBrakeStatus{
						Enabled: true,
						State:   "slowed",
						SlowedPeers: []status.WakeBrakePeerStatus{
							{Peer: "cell02"},
						},
					},
				},
			},
		},
	}

	// Gated off -> returns nil even when wake brake is slowed.
	selfRepairEnabledFn = func() bool { return false }
	if cards := u.RepairCards(); cards != nil {
		t.Fatalf("expected nil when self-repair disabled, got %+v", cards)
	}

	// Gated on -> surfaces fault #11 wake_brake_active (one_click).
	selfRepairEnabledFn = func() bool { return true }
	cards := u.RepairCards()
	found := false
	for _, c := range cards {
		if c.FaultID == 11 && c.Code == "wake_brake_active" && c.Mode == status.RepairModeOneClick {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected fault #11 wake_brake_active card in %+v", cards)
	}
}
