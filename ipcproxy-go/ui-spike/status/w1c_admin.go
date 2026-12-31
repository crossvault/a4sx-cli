package status

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// EnvEnableUIUninstall gates the in-app uninstall trigger (off by default until W4 sign-off).
	EnvEnableUIUninstall = "A4SX_ENABLE_UI_UNINSTALL"
	// EnvEnableUICellAutostart gates the direct CLI per-cell autostart toggle (on by default; set 0/false/no/off to disable).
	EnvEnableUICellAutostart = "A4SX_ENABLE_UI_CELL_AUTOSTART"
)

// UIUninstallEnabled reports whether the in-app uninstall trigger feature flag is turned on.
func UIUninstallEnabled() bool {
	return strings.TrimSpace(os.Getenv(EnvEnableUIUninstall)) == "1"
}

// UICellAutostartEnabled reports whether the direct per-cell autostart CLI toggle is turned on.
// Enabled by default; set A4SX_ENABLE_UI_CELL_AUTOSTART=0 (or false/no/off) to turn it off.
func UICellAutostartEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvEnableUICellAutostart))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

// GetMeshPolicyVersions lists policy history via `<a4sx> mesh policy <meshID> --versions --json`.
func (r *ActionRunner) GetMeshPolicyVersions(ctx context.Context, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-versions", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), []string{"mesh", "policy", meshID, "--versions", "--json"})
	return r.finishJSONAction(ctx, res, out, err, t0, "Loaded policy history", "Loading policy history timed out", "Couldn't load policy history")
}

// RollbackMeshPolicy restores an earlier policy version via `<a4sx> mesh policy <meshID> --rollback <N> --wait`.
func (r *ActionRunner) RollbackMeshPolicy(ctx context.Context, meshID string, version int) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-rollback", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if version <= 0 || version > 1000000 {
		res.Status = ActionStatusError
		res.Summary = "Invalid policy version"
		res.Error = internalErr("policy version must be a positive integer").Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), []string{"mesh", "policy", meshID, "--rollback", strconv.Itoa(version), "--wait"})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Rolled back traffic policy to version %d", version), "Rolling back traffic policy timed out", "Couldn't roll back traffic policy"))
}

// SetMeshPolicyLoosenBy sets who may loosen rules via `<a4sx> mesh policy <meshID> --loosen-by <owner|admins> --wait`.
func (r *ActionRunner) SetMeshPolicyLoosenBy(ctx context.Context, meshID, who string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-loosen-by", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	who = strings.TrimSpace(who)
	if who != "owner" && who != "admins" {
		res.Status = ActionStatusError
		res.Summary = "Invalid policy setting"
		res.Error = internalErr("loosen-by must be owner or admins").Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), []string{"mesh", "policy", meshID, "--loosen-by", who, "--wait"})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Updated loosen permission to %s", who), "Updating traffic policy timed out", "Couldn't update traffic policy"))
}

// SetMeshSettingsAdvanced updates mesh delivery settings including optional offline queue limits and per-cell TTL overrides.
// Mirrors internal/meshcmd/mesh_settings.go validation rules.
func (r *ActionRunner) SetMeshSettingsAdvanced(ctx context.Context, meshID, deliveryTTL, offlineMode string, queueMax int, overflow, cellName string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-settings-set", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	deliveryTTL = strings.TrimSpace(deliveryTTL)
	offlineMode = strings.TrimSpace(offlineMode)
	overflow = strings.TrimSpace(overflow)
	cellName = strings.TrimSpace(cellName)

	if deliveryTTL == "" && offlineMode == "" && queueMax == 0 && overflow == "" && cellName == "" {
		res.Status = ActionStatusError
		res.Summary = "No settings provided"
		res.Error = internalErr("specify at least one setting").Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if cellName != "" {
		if err := ValidateCellName(cellName); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid cell name"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
		if deliveryTTL == "" {
			res.Status = ActionStatusError
			res.Summary = "Delivery TTL required"
			res.Error = "Enter a delivery time (for example 24h) or \"mesh\" to reset this cell."
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	if deliveryTTL != "" {
		isReset := cellName != "" && strings.EqualFold(deliveryTTL, "mesh")
		if !isReset && !validDeliveryTTLRx.MatchString(deliveryTTL) {
			res.Status = ActionStatusError
			res.Summary = "Invalid delivery TTL"
			res.Error = TextDeliveryTimeRange
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	if offlineMode != "" && offlineMode != "drop" && offlineMode != "queue" {
		res.Status = ActionStatusError
		res.Summary = "Invalid offline mode"
		res.Error = internalErr("offline mode must be drop or queue").Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if (queueMax != 0 || overflow != "") && offlineMode != "queue" {
		res.Status = ActionStatusError
		res.Summary = "Offline mode must be queue"
		res.Error = "Queue limit and overflow apply only when offline mode is set to queue."
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if queueMax != 0 && (queueMax < 20 || queueMax > 200) {
		res.Status = ActionStatusError
		res.Summary = "Invalid queue limit"
		res.Error = "Queue limit must be between 20 and 200 messages."
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if overflow != "" && overflow != "drop_newest" && overflow != "drop_oldest" {
		res.Status = ActionStatusError
		res.Summary = "Invalid overflow policy"
		res.Error = internalErr("overflow must be drop_newest or drop_oldest").Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	args := []string{"mesh", "settings", meshID}
	if deliveryTTL != "" {
		args = append(args, "--delivery-ttl", deliveryTTL)
	}
	if offlineMode != "" {
		args = append(args, "--offline", offlineMode)
	}
	if queueMax > 0 {
		args = append(args, "--queue-max", strconv.Itoa(queueMax))
	}
	if overflow != "" {
		args = append(args, "--overflow", overflow)
	}
	if cellName != "" {
		args = append(args, "--cell", cellName)
	}
	args = append(args, "--wait")

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	okSummary := "Updated mesh settings"
	if cellName != "" {
		okSummary = fmt.Sprintf("Updated delivery setting for %s", cellName)
	}
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, okSummary, TextUpdatingMeshSettingsTimedOut, TextCouldntUpdateMeshSettings))
}

// DiagnoseCellJSON runs read-only structured diagnostics via `<a4sx> cell diagnose [peer] --cell <cellName> --json`.
// If an older CLI responds with plain text instead of JSON, the sanitized text is preserved without failing unnecessarily.
func (r *ActionRunner) DiagnoseCellJSON(ctx context.Context, cellName, peer string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "diagnose", CLISource: r.cliSource()}

	if err := ValidateCellName(cellName); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	peer = strings.TrimSpace(peer)
	if peer != "" {
		if err := validateCellRef(peer); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid peer name"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	res.Cell = cellName

	args := []string{"cell", "diagnose"}
	if peer != "" {
		args = append(args, peer)
	}
	args = append(args, "--cell", cellName, "--json")

	out, err := r.run(ctx, r.defaultTimeout(), args)
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	parsed, jsonErr := decodeSanitizedJSONObject(out.Stdout)
	if parsed != nil {
		res.Data = parsed
		if pretty, mErr := json.MarshalIndent(parsed, "", "  "); mErr == nil {
			res.Output = SanitizeOutputWithLimit(string(pretty), r.maxOutputBytes())
		}
	}

	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		if msg := extractJSONErrorMessage(parsed); msg != "" && st == ActionStatusError {
			errMsg = msg
		} else if first := firstNonEmptyLine(res.Output); first != "" && !isJSONOpeningLine(first) && st == ActionStatusError {
			errMsg = first
		}
		res.Error = errMsg
		switch st {
		case ActionStatusTimeout:
			res.Summary = fmt.Sprintf(TextDiagnosticsForTimedOut, cellName)
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
		default:
			res.Summary = fmt.Sprintf("Diagnostics failed for %s", cellName)
		}
		return res
	}

	// Graceful fallback: if CLI succeeded with non-JSON text, return OK with sanitized text output.
	_ = jsonErr
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = fmt.Sprintf("Diagnostics completed for %s", cellName)
	return res
}

// GetMeshUsage queries live account quota & router usage via `<a4sx> mesh usage --json`.
func (r *ActionRunner) GetMeshUsage(ctx context.Context) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-usage", CLISource: r.cliSource()}

	out, err := r.run(ctx, r.runTimeout(ctx, DefaultHostStatusTimeout), []string{"mesh", "usage", "--json"})
	res = r.finishJSONAction(ctx, res, out, err, t0, "Loaded usage summary", "Loading usage timed out", "Couldn't load usage")
	if res.OK && res.Data != nil {
		res.Summary = formatRouterUsageSummary(res.Data)
	}
	return res
}

// SetCellAutostart toggles per-cell restart recovery via `<a4sx> cell autostart --as <cellName> [--mesh <meshID>] on|off --json`.
func (r *ActionRunner) SetCellAutostart(ctx context.Context, cellName, meshID string, on bool) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "cell-autostart", CLISource: r.cliSource()}

	if err := ValidateCellName(cellName); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	meshID = strings.TrimSpace(meshID)
	if meshID != "" {
		if err := ValidateMeshID(meshID); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid mesh ID"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	res.Cell = cellName

	mode := "off"
	okSummary := fmt.Sprintf("Turned off restart recovery for %s", cellName)
	if on {
		mode = "on"
		okSummary = fmt.Sprintf("Turned on restart recovery for %s", cellName)
	}
	args := []string{"cell", "autostart", "--as", cellName}
	if meshID != "" {
		args = append(args, "--mesh", meshID)
	}
	args = append(args, mode, "--json")

	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), args)
	return mayHaveGoneThrough(r.finishJSONAction(ctx, res, out, err, t0, okSummary, "Updating restart recovery timed out", "Couldn't update restart recovery"))
}

func validateWakeSettingState(state string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(state))
	switch s {
	case "on", "off", "unset":
		return s, nil
	default:
		return "", fmt.Errorf("invalid_state")
	}
}

func (r *ActionRunner) runCellWakeVerb(ctx context.Context, action string, cmdPrefix []string, cellName, meshID, state, okSummary, timeoutSummary, failSummary string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: action, CLISource: r.cliSource()}
	if err := ValidateCellName(cellName); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	meshID = strings.TrimSpace(meshID)
	if meshID != "" && meshID != "standalone" {
		if err := ValidateMeshID(meshID); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid mesh ID"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	normState, err := validateWakeSettingState(state)
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = failSummary
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.Cell = cellName

	// Matches #72 CLI syntax verbatim: `a4sx cell <verb> <name> <on|off|unset> [--mesh MESH_ID|standalone]` (no --as).
	args := append(append([]string(nil), cmdPrefix...), cellName, normState)
	if meshID != "" {
		args = append(args, "--mesh", meshID)
	}
	out, runErr := r.run(ctx, r.runTimeout(ctx, 15*time.Second), args)
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, runErr, t0, okSummary, timeoutSummary, failSummary))
}

// CellWakingUIEnabled is the single switch gating cell waking (`cell wake`),
// endless-reply slowing (`cell slow-down-replies`), `waking_msg_id`, and their
// UI controls. Off for 0.1.8 because signed 1.0.7 CLI does not implement those
// subcommands or emit `waking_msg_id`.
// Turning this on needs the review's yes on the final code.
const CellWakingUIEnabled = false

// SetCellAutoWake updates per-cell waking via `<a4sx> cell wake <name> on|off|unset [--mesh MESH_ID|standalone]`.
func (r *ActionRunner) SetCellAutoWake(ctx context.Context, cellName, meshID, state string) ActionResult {
	if !CellWakingUIEnabled {
		return ActionResult{
			OK:          false,
			Action:      "cell-wake",
			Status:      ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
			CLISource:   r.cliSource(),
		}
	}
	return r.runCellWakeVerb(
		ctx,
		"cell-wake",
		[]string{"cell", "wake"},
		cellName,
		meshID,
		state,
		fmt.Sprintf("Updated waking for %s", cellName),
		"Updating waking timed out",
		"Couldn't update waking",
	)
}

// SetCellSlowDownReplies updates per-cell endless-reply slowing via `<a4sx> cell slow-down-replies <name> on|off|unset [--mesh MESH_ID|standalone]`.
func (r *ActionRunner) SetCellSlowDownReplies(ctx context.Context, cellName, meshID, state string) ActionResult {
	if !CellWakingUIEnabled {
		return ActionResult{
			OK:          false,
			Action:      "cell-slow-down-replies",
			Status:      ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
			CLISource:   r.cliSource(),
		}
	}
	return r.runCellWakeVerb(
		ctx,
		"cell-slow-down-replies",
		[]string{"cell", "slow-down-replies"},
		cellName,
		meshID,
		state,
		fmt.Sprintf("Updated slow down endless replies for %s", cellName),
		"Updating slow down endless replies timed out",
		"Couldn't update slow down endless replies",
	)
}

// PluginStatusAll queries installed plugin status across all supported harnesses via `<a4sx> plugin status --all --json`.
func (r *ActionRunner) PluginStatusAll(ctx context.Context) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "plugin-status", CLISource: r.cliSource()}

	out, err := r.run(ctx, r.runTimeout(ctx, 15*time.Second), []string{"plugin", "status", "--all", "--json"})
	res = r.finishJSONAction(ctx, res, out, err, t0, "Loaded plugin status", "Checking plugins timed out", "Couldn't check plugin status")
	if res.OK && res.Data != nil {
		if list, ok := res.Data["harnesses"].([]any); ok {
			installed := 0
			for _, item := range list {
				if m, ok := item.(map[string]any); ok {
					if b, _ := m["installed"].(bool); b {
						installed++
					}
				}
			}
			res.Summary = fmt.Sprintf("%d of %d plugins installed", installed, len(list))
		}
	}
	return res
}

// UninstallA4SX runs `<a4sx> uninstall [--keep-plugin] --json`.
// It NEVER passes `--delete-keys`, so cell keys and mesh membership files are always preserved.
// Requires explicit feature-flag opt-in via A4SX_ENABLE_UI_UNINSTALL=1 unless enabled is passed by caller/test.
func (r *ActionRunner) UninstallA4SX(ctx context.Context, keepPlugin bool) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "uninstall", CLISource: r.cliSource()}

	args := []string{"uninstall"}
	if keepPlugin {
		args = append(args, "--keep-plugin")
	}
	args = append(args, "--json")

	out, err := r.run(ctx, r.runTimeout(ctx, 60*time.Second), args)
	return mayHaveGoneThrough(r.finishJSONAction(ctx, res, out, err, t0, "Uninstalled a4sx (your keys were kept)", "Uninstall timed out", "Couldn't uninstall a4sx"))
}
