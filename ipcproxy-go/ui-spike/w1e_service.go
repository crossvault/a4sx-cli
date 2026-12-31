package main

import (
	"context"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Feature-flag seam (overridable in unit tests; production reads env flags).
var uiPluginMutatorsEnabledFn = status.UIPluginMutatorsEnabled

// GetMeshPolicyEffective returns the effective policy summary via `a4sx mesh policy <meshID> --effective --json`.
func (u *UI) GetMeshPolicyEffective(meshID string) status.ActionResult {
	return u.actionRunner().GetMeshPolicyEffective(context.Background(), meshID)
}

// GetMeshPolicyMatrixForCell returns the policy matrix filtered to one cell via
// `a4sx mesh policy <meshID> --show-matrix --cell <cellRef> --json`.
func (u *UI) GetMeshPolicyMatrixForCell(meshID, cellRef string) status.ActionResult {
	return u.actionRunner().GetMeshPolicyMatrixForCell(context.Background(), meshID, cellRef)
}

// ExportMeshPolicy returns the exported policy document JSON via `a4sx mesh policy <meshID> --export`.
func (u *UI) ExportMeshPolicy(meshID string) status.ActionResult {
	return u.actionRunner().ExportMeshPolicy(context.Background(), meshID)
}

// TestMeshPolicy runs a dry-run validation & embedded tests via `a4sx mesh policy <meshID> --test [--file <tmp>] --json`.
func (u *UI) TestMeshPolicy(meshID, docJSON string) status.ActionResult {
	return u.actionRunner().TestMeshPolicy(context.Background(), meshID, docJSON)
}

// SetMeshPolicyMode switches policy mode ("grants" or "preset") and refreshes snapshot on success.
func (u *UI) SetMeshPolicyMode(meshID, mode, preset string) status.ActionResult {
	res := u.actionRunner().SetMeshPolicyMode(context.Background(), meshID, mode, preset)
	if res.OK {
		u.refresh()
	}
	return res
}

// ResetMeshPolicy clears policy overrides back to the preset default (must be confirmed in UI) and refreshes snapshot.
func (u *UI) ResetMeshPolicy(meshID string) status.ActionResult {
	res := u.actionRunner().ResetMeshPolicy(context.Background(), meshID)
	if res.OK {
		u.refresh()
	}
	return res
}

// ApplyMeshPolicyFile applies a JSON policy document (must be confirmed in UI) and refreshes snapshot on success.
func (u *UI) ApplyMeshPolicyFile(meshID, docJSON string, ifVersion int) status.ActionResult {
	res := u.actionRunner().ApplyMeshPolicyFile(context.Background(), meshID, docJSON, ifVersion)
	if res.OK {
		u.refresh()
	}
	return res
}

// ImportMeshPolicyFlows imports observed flows via `a4sx mesh policy <meshID> --import-flows --yes --wait --json`
// (must be confirmed in UI) and refreshes snapshot on success.
func (u *UI) ImportMeshPolicyFlows(meshID string) status.ActionResult {
	if !status.ImportFlowsUIEnabled {
		return status.ActionResult{
			OK:          false,
			Action:      "mesh-policy-import-flows",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
		}
	}
	res := u.actionRunner().ImportMeshPolicyFlows(context.Background(), meshID)
	if res.OK {
		u.refresh()
	}
	return res
}

// InstallPlugin installs an AI harness plugin via `a4sx plugin install <harness>`.
// On by default; set A4SX_ENABLE_UI_PLUGIN_MUTATORS=0 (or false/no/off) to disable.
func (u *UI) InstallPlugin(harness string) status.ActionResult {
	if !uiPluginMutatorsEnabledFn() {
		return status.ActionResult{
			OK:          false,
			Action:      "plugin-install",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "In-app plugin installation is disabled in this build",
		}
	}
	res := u.actionRunner().InstallPlugin(context.Background(), harness)
	if res.OK {
		u.refresh()
	}
	return res
}

// UninstallPlugin removes an AI harness plugin via `a4sx plugin uninstall <harness>`.
// On by default; set A4SX_ENABLE_UI_PLUGIN_MUTATORS=0 (or false/no/off) to disable.
func (u *UI) UninstallPlugin(harness string) status.ActionResult {
	if !uiPluginMutatorsEnabledFn() {
		return status.ActionResult{
			OK:          false,
			Action:      "plugin-uninstall",
			Status:      status.ActionStatusUnavailable,
			Unavailable: true,
			Summary:     TextPluginUninstallDisabledInBuild,
		}
	}
	res := u.actionRunner().UninstallPlugin(context.Background(), harness)
	if res.OK {
		u.refresh()
	}
	return res
}
