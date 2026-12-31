package status

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// EnvEnableUIPluginMutators gates in-app plugin install/uninstall mutators (on by default; set 0/false/no/off to disable).
	EnvEnableUIPluginMutators = "A4SX_ENABLE_UI_PLUGIN_MUTATORS"

	// maxPolicyTestDocBytes caps optional policy JSON submitted for dry-run `--test --file`.
	maxPolicyTestDocBytes = 512 << 10
)

// UIPluginMutatorsEnabled reports whether in-app plugin install/uninstall mutators are turned on.
// Enabled by default; set A4SX_ENABLE_UI_PLUGIN_MUTATORS=0 (or false/no/off) to turn it off.
func UIPluginMutatorsEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(EnvEnableUIPluginMutators))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

var allowedPluginHarnesses = map[string]bool{
	"claude-code":    true,
	"antigravity":    true,
	"claude-desktop": true,
	"cursor":         true,
	"codex":          true,
	"opencode":       true,
	"chatgpt":        true,
	"grok":           true,
}

// ValidatePluginHarness checks that harness is a known supported plugin identifier.
func ValidatePluginHarness(harness string) error {
	h := strings.TrimSpace(harness)
	if !allowedPluginHarnesses[h] {
		return internalErr("invalid harness: must be one of claude-code, antigravity, claude-desktop, cursor, codex, opencode, chatgpt, or grok")
	}
	return nil
}

// GetMeshPolicyEffective returns the effective per-cell policy summary via `<a4sx> mesh policy <meshID> --effective --json`.
func (r *ActionRunner) GetMeshPolicyEffective(ctx context.Context, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-effective", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(withStdoutLimit(ctx, maxTrafficTableBytes), r.runTimeout(ctx, 30*time.Second), []string{"mesh", "policy", meshID, "--effective", "--json"})
	res = r.finishJSONAction(ctx, res, out, err, t0, "Loaded effective policy", "Loading effective policy timed out", "Couldn't load effective policy")
	if res.OK && res.Data != nil {
		if eff, ok := res.Data["effective"].(map[string]any); ok {
			if cells, ok := eff["cells"].([]any); ok {
				pol, _ := eff["policy"].(string)
				if pol != "" {
					res.Summary = fmt.Sprintf("Effective policy: %s (%d cells)", pol, len(cells))
				} else {
					res.Summary = fmt.Sprintf("Effective policy loaded (%d cells)", len(cells))
				}
			}
		}
	}
	return res
}

// GetMeshPolicyMatrixForCell returns the policy reachability matrix filtered to one cell via
// `<a4sx> mesh policy <meshID> --show-matrix --cell <cellRef> --json`.
func (r *ActionRunner) GetMeshPolicyMatrixForCell(ctx context.Context, meshID, cellRef string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-matrix-cell", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	cellRef = strings.TrimSpace(cellRef)
	if err := validateCellRef(cellRef); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell reference"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.Cell = cellRef

	out, err := r.run(withStdoutLimit(ctx, maxTrafficTableBytes), r.runTimeout(ctx, 30*time.Second), []string{"mesh", "policy", meshID, "--show-matrix", "--cell", cellRef, "--json"})
	if err != nil {
		return r.finishJSONAction(ctx, res, out, err, t0, fmt.Sprintf("Loaded matrix for %s", cellRef), "Loading cell matrix timed out", "Couldn't load cell matrix")
	}
	if out.Truncated {
		res.Status = ActionStatusError
		res.Summary = "Cell matrix too large"
		res.Error = TextAnswerNotReadable
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	parsed, jsonErr := decodeSanitizedJSONObject(out.Stdout)
	if jsonErr != nil || parsed == nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't load cell matrix"
		res.Error = TextAnswerNotReadable
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Data = parsed
	res.ExitCode = out.ExitCode
	if pretty, mErr := json.MarshalIndent(parsed, "", "  "); mErr == nil {
		res.Output = SanitizeOutputWithLimit(string(pretty), r.maxOutputBytes())
	}
	rowCount := 0
	if rows, ok := parsed["rows"].([]any); ok {
		rowCount = len(rows)
	}
	res.Summary = fmt.Sprintf("Matrix for %s (%d rows)", cellRef, rowCount)
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}

// ExportMeshPolicy exports the raw policy document JSON into memory via `<a4sx> mesh policy <meshID> --export`.
// It intentionally never passes `--out`, so untrusted UI input cannot choose arbitrary filesystem paths.
func (r *ActionRunner) ExportMeshPolicy(ctx context.Context, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-export", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(withStdoutLimit(ctx, maxPolicyTestDocBytes), r.runTimeout(ctx, 30*time.Second), []string{"mesh", "policy", meshID, "--export"})
	res = r.finishJSONAction(ctx, res, out, err, t0, "Exported policy document", "Exporting policy timed out", "Couldn't export policy")
	if res.OK && res.Data != nil {
		if ver, ok := res.Data["version"].(float64); ok && ver > 0 {
			res.Summary = fmt.Sprintf("Exported policy document (version %d)", int(ver))
		}
	}
	if res.OK {
		// The export is the document itself: complete and unchanged, not masked or cut like what is only shown.
		var doc bytes.Buffer
		if out.Truncated || json.Indent(&doc, bytes.TrimSpace(out.Stdout), "", "  ") != nil {
			res.OK, res.Status, res.Data, res.Output = false, ActionStatusError, nil, ""
			res.Summary, res.Error = "Couldn't export policy", TextAnswerNotReadable
			return res
		}
		res.Output = doc.String()
	}
	return res
}

// writeTempPolicyDoc validates that docJSON is a valid JSON object <= 512 KiB and writes it to a
// private temp directory (0600 file). The caller must remove tmpDir via `defer os.RemoveAll(tmpDir)`.
func writeTempPolicyDoc(docJSON, dirPrefix, errLabel, invalidMsg string) (tmpDir, tmpFile, summary, errMsg string) {
	if len(docJSON) > maxPolicyTestDocBytes {
		return "", "", "Policy document too large", "Policy document must be 512 KB or smaller."
	}
	var check map[string]any
	if err := json.Unmarshal([]byte(docJSON), &check); err != nil || check == nil {
		return "", "", "Invalid policy JSON", invalidMsg
	}
	tmpDir, err := os.MkdirTemp("", dirPrefix)
	if err != nil {
		return "", "", "Couldn't prepare " + errLabel, internalErr("failed to create temp dir").Error()
	}
	tmpFile = filepath.Join(tmpDir, "policy.json")
	if err := os.WriteFile(tmpFile, []byte(docJSON), 0o600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", "", "Couldn't prepare " + errLabel, internalErr("failed to write temp policy file").Error()
	}
	return tmpDir, tmpFile, "", ""
}

// TestMeshPolicy runs a dry-run policy validation and embedded test suite via
// `<a4sx> mesh policy <meshID> --test [--file <tmp>] --json`.
// When docJSON is non-empty, it must be a valid JSON object <= 512 KiB and is written to a private temp file
// that is removed before returning.
func (r *ActionRunner) TestMeshPolicy(ctx context.Context, meshID, docJSON string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-test", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	args := []string{"mesh", "policy", meshID, "--test"}
	docJSON = strings.TrimSpace(docJSON)
	if docJSON != "" {
		tmpDir, tmpFile, sum, errMsg := writeTempPolicyDoc(
			docJSON,
			"a4sx-policy-test-*",
			"policy test",
			"Enter a valid JSON policy object before running a dry-run test.",
		)
		if errMsg != "" {
			res.Status = ActionStatusError
			res.Summary = sum
			res.Error = errMsg
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
		defer os.RemoveAll(tmpDir)
		args = append(args, "--file", tmpFile)
	}
	args = append(args, "--json")

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	parsed, _ := decodeSanitizedJSONObject(out.Stdout)
	if parsed != nil {
		res.Data = parsed
		if pretty, mErr := json.MarshalIndent(parsed, "", "  "); mErr == nil {
			res.Output = SanitizeOutputWithLimit(string(pretty), r.maxOutputBytes())
		}
		if testObj, ok := parsed["test"].(map[string]any); ok {
			valid, hasValid := testObj["valid"].(bool)
			passed := 0
			failed := 0
			if testsObj, ok := testObj["tests"].(map[string]any); ok {
				if p, ok := testsObj["passed"].(float64); ok {
					passed = int(p)
				}
				if fl, ok := testsObj["failed"].([]any); ok {
					failed = len(fl)
				}
			}
			if hasValid && !valid {
				res.Status = ActionStatusError
				res.Summary = "Policy document is invalid"
				if errs, ok := testObj["errors"].([]any); ok && len(errs) > 0 {
					if e0, ok := errs[0].(map[string]any); ok {
						reason, _ := e0["reason"].(string)
						path, _ := e0["path"].(string)
						if reason != "" || path != "" {
							res.Error = strings.TrimSpace(reason + " " + path)
						}
					}
				}
				return res
			}
			if failed > 0 {
				res.Status = ActionStatusError
				res.Summary = fmt.Sprintf("Policy check: %d passed, %d failed", passed, failed)
				res.Error = fmt.Sprintf("%d policy test(s) failed.", failed)
				return res
			}
			if err == nil {
				res.OK = true
				res.Status = ActionStatusOK
				res.Summary = fmt.Sprintf("Policy check passed (%d passed, 0 failed)", passed)
				return res
			}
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
			res.Summary = "Policy dry-run timed out"
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
		default:
			res.Summary = "Couldn't run policy dry-run"
		}
		return res
	}

	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = "Policy check passed"
	return res
}

// SetMeshPolicyMode switches policy evaluation mode via
// `<a4sx> mesh policy <meshID> --mode <grants|preset> [--preset <open|own|closed>] --wait`.
func (r *ActionRunner) SetMeshPolicyMode(ctx context.Context, meshID, mode, preset string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-mode", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	mode = strings.TrimSpace(mode)
	preset = strings.TrimSpace(preset)
	if mode != "grants" && mode != "preset" {
		res.Status = ActionStatusError
		res.Summary = "Invalid policy mode"
		res.Error = internalErr("mode must be grants or preset").Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if mode == "preset" {
		if err := validateMeshPolicyPreset(preset); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid policy preset"
			res.Error = "Select a preset (open, own, or closed) when switching to preset mode."
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	} else if preset != "" {
		res.Status = ActionStatusError
		res.Summary = "Invalid policy preset"
		res.Error = internalErr("preset must be empty when mode is grants").Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	args := []string{"mesh", "policy", meshID, "--mode", mode}
	if mode == "preset" {
		args = append(args, "--preset", preset)
	}
	args = append(args, "--wait")

	okSummary := "Switched policy mode to grants"
	if mode == "preset" {
		okSummary = fmt.Sprintf("Switched policy mode to preset (%s)", preset)
	}
	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, okSummary, "Switching policy mode timed out", "Couldn't switch policy mode"))
}

// ResetMeshPolicy clears all policy overrides back to the mesh preset via
// `<a4sx> mesh policy <meshID> --reset --yes --wait`.
// Callers in the UI must gate this behind a confirmation modal.
func (r *ActionRunner) ResetMeshPolicy(ctx context.Context, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-reset", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), []string{"mesh", "policy", meshID, "--reset", "--yes", "--wait"})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, "Reset policy overrides to preset defaults", "Resetting policy timed out", "Couldn't reset policy overrides"))
}

// ApplyMeshPolicyFile applies a JSON policy document via
// `<a4sx> mesh policy <meshID> --file <tmp> [--if-version <N>] --yes --wait --json`.
// docJSON must be a valid JSON object <= 512 KiB and is written to a 0600 temp file removed before returning.
// If ifVersion > 0, `--if-version` is passed as an optimistic-lock check.
// Callers in the UI must gate this behind a confirmation modal.
func (r *ActionRunner) ApplyMeshPolicyFile(ctx context.Context, meshID, docJSON string, ifVersion int) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-apply", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if ifVersion < 0 || ifVersion > 1000000 {
		res.Status = ActionStatusError
		res.Summary = "Invalid policy version"
		res.Error = internalErr("if-version must be between 0 and 1000000").Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	docJSON = strings.TrimSpace(docJSON)
	if docJSON == "" {
		res.Status = ActionStatusError
		res.Summary = "Policy JSON required"
		res.Error = "Enter a valid JSON policy object before applying."
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	tmpDir, tmpFile, sum, errMsg := writeTempPolicyDoc(
		docJSON,
		"a4sx-policy-apply-*",
		"policy apply",
		"Enter a valid JSON policy object before applying.",
	)
	if errMsg != "" {
		res.Status = ActionStatusError
		res.Summary = sum
		res.Error = errMsg
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	defer os.RemoveAll(tmpDir)

	args := []string{"mesh", "policy", meshID, "--file", tmpFile}
	if ifVersion > 0 {
		args = append(args, "--if-version", strconv.Itoa(ifVersion))
	}
	args = append(args, "--yes", "--wait", "--json")

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	res = mayHaveGoneThrough(r.finishJSONAction(ctx, res, out, err, t0, "Applied policy document", "Applying policy document timed out", "Couldn't apply policy document"))
	if res.OK && res.Data != nil {
		if saved, ok := res.Data["saved"].(map[string]any); ok {
			ver, hasVer := saved["version"].(float64)
			unchanged, _ := saved["unchanged"].(bool)
			if unchanged && hasVer && ver > 0 {
				res.Summary = fmt.Sprintf("Policy unchanged (version %d)", int(ver))
			} else if hasVer && ver > 0 {
				res.Summary = fmt.Sprintf("Applied policy document (version %d)", int(ver))
			} else if confirmed, _ := saved["confirmed"].(bool); confirmed {
				res.Summary = "Applied policy document (confirmed in browser)"
			}
		}
	}
	return res
}

// ImportFlowsUIEnabled gates the "Import observed flows" UI and RPC.
// Off for 0.1.8 because signed 1.0.7 CLI returns cli.NotInBuild for --import-flows.
const ImportFlowsUIEnabled = false

// ImportMeshPolicyFlows invokes `<a4sx> mesh policy <meshID> --import-flows --yes --wait --json`.
// Note: in Go CLI (`internal/meshcmd/mesh_policy.go:587`), `--import-flows` currently returns
// `cli.NotInBuild` (exit 2); in Python `cli/amdx.py:55667`, it builds a local draft without uploading.
// Callers in the UI must gate this behind a confirmation modal.
func (r *ActionRunner) ImportMeshPolicyFlows(ctx context.Context, meshID string) ActionResult {
	if !ImportFlowsUIEnabled {
		return ActionResult{
			OK:          false,
			Action:      "mesh-policy-import-flows",
			Status:      ActionStatusUnavailable,
			Unavailable: true,
			Summary:     "not available in this version",
			CLISource:   r.cliSource(),
		}
	}
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-import-flows", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), []string{"mesh", "policy", meshID, "--import-flows", "--yes", "--wait", "--json"})
	return mayHaveGoneThrough(r.finishJSONAction(ctx, res, out, err, t0, "Imported observed flows into policy", "Importing observed flows timed out", "Couldn't import observed flows"))
}

// InstallPlugin installs an AI harness plugin via `<a4sx> plugin install <harness>`.
// On by default (disable via A4SX_ENABLE_UI_PLUGIN_MUTATORS=0) and requires per-harness confirmation modal in UI.
func (r *ActionRunner) InstallPlugin(ctx context.Context, harness string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "plugin-install", CLISource: r.cliSource()}

	harness = strings.TrimSpace(harness)
	if err := ValidatePluginHarness(harness); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid harness"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 60*time.Second), []string{"plugin", "install", harness})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Installed plugin for %s", harness), fmt.Sprintf("Installing %s plugin timed out", harness), fmt.Sprintf("Couldn't install %s plugin", harness)))
}

// UninstallPlugin removes an AI harness plugin via `<a4sx> plugin uninstall <harness>`.
// On by default (disable via A4SX_ENABLE_UI_PLUGIN_MUTATORS=0) and requires per-harness confirmation modal in UI.
func (r *ActionRunner) UninstallPlugin(ctx context.Context, harness string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "plugin-uninstall", CLISource: r.cliSource()}

	harness = strings.TrimSpace(harness)
	if err := ValidatePluginHarness(harness); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid harness"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 60*time.Second), []string{"plugin", "uninstall", harness})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Removed plugin for %s", harness), fmt.Sprintf("Removing %s plugin timed out", harness), fmt.Sprintf("Couldn't remove %s plugin", harness)))
}
