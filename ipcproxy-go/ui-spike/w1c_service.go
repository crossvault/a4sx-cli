package main

import (
	"context"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Feature-flag seams (overridable in unit tests; production reads env flags).
var (
	uiUninstallEnabledFn     = status.UIUninstallEnabled
	uiCellAutostartEnabledFn = status.UICellAutostartEnabled
)

// GetMeshPolicyVersions lists policy history for meshID via `a4sx mesh policy <meshID> --versions --json`.
func (u *UI) GetMeshPolicyVersions(meshID string) status.ActionResult {
	return u.actionRunner().GetMeshPolicyVersions(context.Background(), meshID)
}

// RollbackMeshPolicy rolls back meshID's traffic policy to version and refreshes the snapshot on success.
func (u *UI) RollbackMeshPolicy(meshID string, version int) status.ActionResult {
	res := u.actionRunner().RollbackMeshPolicy(context.Background(), meshID, version)
	if res.OK {
		u.refresh()
	}
	return res
}

// SetMeshPolicyLoosenBy sets who may loosen rules ("owner" or "admins") and refreshes the snapshot on success.
func (u *UI) SetMeshPolicyLoosenBy(meshID, who string) status.ActionResult {
	res := u.actionRunner().SetMeshPolicyLoosenBy(context.Background(), meshID, who)
	if res.OK {
		u.refresh()
	}
	return res
}

// SetMeshSettingsAdvanced updates mesh delivery settings including offline queue limits and per-cell TTL overrides.
func (u *UI) SetMeshSettingsAdvanced(meshID, deliveryTTL, offlineMode string, queueMax int, overflow, cellName string) status.ActionResult {
	res := u.actionRunner().SetMeshSettingsAdvanced(context.Background(), meshID, deliveryTTL, offlineMode, queueMax, overflow, cellName)
	if res.OK {
		u.refresh()
	}
	return res
}

// DiagnoseCellJSON runs read-only structured diagnostics via `a4sx cell diagnose [peer] --cell <cellName> --json`.
func (u *UI) DiagnoseCellJSON(cellName, peer string) status.ActionResult {
	return u.actionRunner().DiagnoseCellJSON(context.Background(), cellName, peer)
}

// GetMeshUsage fetches live account quota & router usage via `a4sx mesh usage --json`.
func (u *UI) GetMeshUsage() status.ActionResult {
	return u.actionRunner().GetMeshUsage(context.Background())
}

// SetCellAutostart toggles per-cell restart recovery via `a4sx cell autostart`.
// Enabled by default; set A4SX_ENABLE_UI_CELL_AUTOSTART=0 (or false/no/off) to disable.
func (u *UI) SetCellAutostart(cellName, meshID string, on bool) status.ActionResult {
	if !uiCellAutostartEnabledFn() {
		return status.ActionResult{
			OK:          false,
			Action:      "cell-autostart",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "Per-cell restart recovery is disabled in this build",
		}
	}
	res := u.actionRunner().SetCellAutostart(context.Background(), cellName, meshID, on)
	if res.OK {
		u.refresh()
	}
	return res
}

// CellWakingEnabled reports whether cell waking, slow-down-replies, and waking_msg_id UI are enabled.
func (u *UI) CellWakingEnabled() bool {
	return status.CellWakingUIEnabled
}

// SetCellAutoWake toggles per-cell waking via `a4sx cell wake <name> on|off|unset [--mesh MESH_ID|standalone]`.
func (u *UI) SetCellAutoWake(cellName, meshID, state string) status.ActionResult {
	if !status.CellWakingUIEnabled {
		return status.ActionResult{
			OK:          false,
			Action:      "cell-wake",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
		}
	}
	res := u.actionRunner().SetCellAutoWake(context.Background(), cellName, meshID, state)
	if res.OK {
		u.refresh()
	}
	return res
}

// DismissCellWakePrompt persists wake_prompt_dismissed=true for one local cell in cells.json
// without changing auto_wake or auto_wake_off.
func (u *UI) DismissCellWakePrompt(cellName, meshID, instanceID string) status.ActionResult {
	if !status.CellWakingUIEnabled {
		return status.ActionResult{
			OK:          false,
			Action:      "wake-dismiss-prompt",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
		}
	}
	res := status.DismissCellWakePrompt(cellName, meshID, instanceID)
	if res.OK {
		u.refresh()
	}
	return res
}

// SetCellSlowDownReplies toggles per-cell endless-reply slowing via `a4sx cell slow-down-replies`.
func (u *UI) SetCellSlowDownReplies(cellName, meshID, state string) status.ActionResult {
	if !status.CellWakingUIEnabled {
		return status.ActionResult{
			OK:          false,
			Action:      "cell-slow-down-replies",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
		}
	}
	res := u.actionRunner().SetCellSlowDownReplies(context.Background(), cellName, meshID, state)
	if res.OK {
		u.refresh()
	}
	return res
}

// DeliverWakeNow triggers one immediate coalesced wake-up for a slowed peer via loopback POST /v1/wake/deliver-now.
func (u *UI) DeliverWakeNow(cellName, instanceID, peer string) status.ActionResult {
	if !status.CellWakingUIEnabled {
		return status.ActionResult{
			OK:          false,
			Action:      "wake-deliver-now",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
		}
	}
	res := status.DeliverWakeNow(cli.StateA4sx(), cellName, instanceID, peer)
	if res.OK {
		u.refresh()
	}
	return res
}

// SetCellGrokPerm saves per-cell Grok tool-permission ticks (and optional decline marker) in cells.json.
// When enableWake is true and declined is false, also enables waking for the cell in one click.
func (u *UI) SetCellGrokPerm(cellName, instanceID, meshID string, allowRead, allowSend, declined, enableWake bool) status.ActionResult {
	if !status.CellWakingUIEnabled {
		return status.ActionResult{
			OK:          false,
			Action:      "wake-grok-perm",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
		}
	}
	res := status.SaveCellGrokPerm(instanceID, allowRead, allowSend, declined)
	if !res.OK {
		return res
	}
	if !declined && enableWake {
		wRes := u.actionRunner().SetCellAutoWake(context.Background(), cellName, meshID, "on")
		if !wRes.OK {
			u.refresh()
			return wRes
		}
	}
	u.refresh()
	return res
}

// ApproveGrokSend sends the proxy's own exact stored draft via the app-only uiToken
// using ONLY (draftID, sha256) — never caller-supplied text.
func (u *UI) ApproveGrokSend(cellName, instanceID, draftID, sha256 string) status.ActionResult {
	if !status.CellWakingUIEnabled {
		return status.ActionResult{
			OK:          false,
			Action:      "wake-approve-grok-send",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
		}
	}
	res := status.ApproveGrokSend(cli.StateA4sx(), cellName, instanceID, draftID, sha256)
	u.refresh()
	return res
}

// DiscardWakeDraft removes one waiting draft by draft_id via the normal cell token (never sends).
func (u *UI) DiscardWakeDraft(cellName, instanceID, draftID string) status.ActionResult {
	if !status.CellWakingUIEnabled {
		return status.ActionResult{
			OK:          false,
			Action:      "wake-discard-draft",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
		}
	}
	res := status.DiscardWakeDraft(cli.StateA4sx(), cellName, instanceID, draftID)
	u.refresh()
	return res
}

// ResetGrokReadBlock clears a user-settings read block after the person updates Grok settings.
func (u *UI) ResetGrokReadBlock(cellName, instanceID string) status.ActionResult {
	if !status.CellWakingUIEnabled {
		return status.ActionResult{
			OK:          false,
			Action:      "wake-reset-grok-read-block",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
		}
	}
	res := status.ResetGrokReadBlock(cli.StateA4sx(), cellName, instanceID)
	u.refresh()
	return res
}

// AllowUntriedWakeVersion persists exact untried-version consent for this cell in cells.json
// and asks the running proxy to retry waking waiting messages.
func (u *UI) AllowUntriedWakeVersion(cellName, instanceID, version string) status.ActionResult {
	if !status.CellWakingUIEnabled {
		return status.ActionResult{
			OK:          false,
			Action:      "wake-allow-untried-version",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
		}
	}
	res := status.AllowUntriedWakeVersion(cli.StateA4sx(), cellName, instanceID, version)
	u.refresh()
	return res
}

// PluginStatusAll reports installed plugin status across all supported harnesses via `a4sx plugin status --all --json`.
func (u *UI) PluginStatusAll() status.ActionResult {
	return u.actionRunner().PluginStatusAll(context.Background())
}

// UninstallA4SX runs `a4sx uninstall [--keep-plugin] --json` (preserving keys).
// Gated behind A4SX_ENABLE_UI_UNINSTALL=1 until installer/uninstaller (W4) is finalized.
func (u *UI) UninstallA4SX(keepPlugin bool) status.ActionResult {
	if !uiUninstallEnabledFn() {
		return status.ActionResult{
			OK:          false,
			Action:      "uninstall",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "In-app uninstall is disabled in this build",
		}
	}
	res := u.actionRunner().UninstallA4SX(context.Background(), keepPlugin)
	if res.OK {
		u.refresh()
	}
	return res
}
