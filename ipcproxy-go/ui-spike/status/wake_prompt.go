package status

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// WakePromptState is the per-cell wake-consent state read directly from cells.json
// without caching (fail-closed on unreadable, non-private, symlink, or corrupt files).
type WakePromptState struct {
	AutoWakeState       string `json:"auto_wake_state"` // "on", "off", or "unset"
	WakePromptDismissed bool   `json:"wake_prompt_dismissed,omitempty"`
	Unreadable          bool   `json:"unreadable,omitempty"`
}

// ReadWakePromptState reads one cell's auto_wake and wake_prompt_dismissed flags from <a4sxDir>/cells.json
// via cli.ReadCellAutoWakePolicy (symlink refusal, 0600/DACL check, no cache).
func ReadWakePromptState(a4sxDir, instanceID string) WakePromptState {
	if a4sxDir == "" || instanceID == "" {
		return WakePromptState{AutoWakeState: "unset"}
	}
	pol, err := cli.ReadCellAutoWakePolicy(filepath.Join(a4sxDir, "cells.json"), instanceID)
	if err != nil {
		return WakePromptState{
			AutoWakeState:       "off",
			WakePromptDismissed: false,
			Unreadable:          true,
		}
	}
	return WakePromptState{
		AutoWakeState:       pol.State,
		WakePromptDismissed: pol.WakePromptDismissed,
	}
}

// DismissCellWakePrompt persists wake_prompt_dismissed=true for one local cell in cells.json
// without altering auto_wake or auto_wake_off.
func DismissCellWakePrompt(cellName, meshID, instanceID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "cell-wake-prompt-dismiss"}

	cellName = strings.TrimSpace(cellName)
	meshID = strings.TrimSpace(meshID)
	instanceID = strings.TrimSpace(instanceID)
	if err := ValidateCellName(cellName); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if meshID != "" && meshID != "standalone" {
		if err := ValidateMeshID(meshID); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid mesh ID"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	if instanceID != "" && !cli.MeshInsIDRE.MatchString(instanceID) {
		res.Status = ActionStatusError
		res.Summary = "Invalid instance ID"
		res.Error = "invalid_instance_id"
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.Cell = cellName

	if err := cli.DismissCellWakePrompt(cellName, meshID, instanceID); err != nil {
		res.Status = ActionStatusError
		res.Summary = fmt.Sprintf("Couldn't save choice for %s", cellName)
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = fmt.Sprintf("Saved waking prompt choice for %s", cellName)
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}
