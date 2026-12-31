package status

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	a4cli "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

var errFocusUnsupported = errors.New("Bringing a session window to the front is only supported on Windows and macOS")

var (
	validMeshNameRx     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)
	validNewCellNameRx  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$`)
	validTrafficPartyRx = regexp.MustCompile(`^(?:(?:cell|group|tag|user):)?[A-Za-z0-9][A-Za-z0-9._:@-]{0,79}$`)
	validInviteEmailRx  = regexp.MustCompile(`^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$`)
	validInviteExpRx    = regexp.MustCompile(`^[0-9]{1,4}[mhd]$`)
	validInviteIDRx     = regexp.MustCompile(`^inv_[A-Za-z0-9]+$`)
	validInviteSecretRx = regexp.MustCompile(`^a4sx_minv_[A-Za-z0-9_-]{16,128}$`)
	validRequestIDRx    = regexp.MustCompile(`^jrq_[A-Za-z0-9]+$`)
	validInstanceIDRx   = regexp.MustCompile(`^ins_[A-Za-z0-9_-]{1,64}$`)
	validDeliveryTTLRx  = regexp.MustCompile(`^(?:[0-9]+[smh])+$`)
	validTargetPIDRx    = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	validSessionIDRx    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	standaloneCodeTokRx = regexp.MustCompile(`(?i)\bcode\s*[:=]\s*[^\s,;}\]]+`)
)

// ValidateNewCellName enforces the server/CLI rule for newly created, renamed, or attached cell names.
func ValidateNewCellName(cellName string) error {
	if !validNewCellNameRx.MatchString(cellName) {
		return errors.New(TextCellNameRule)
	}
	return nil
}

// ValidateTargetPID strictly validates a numeric OS process ID in 1..4294967295 (uint32).
func ValidateTargetPID(raw string) (uint32, error) {
	if !validTargetPIDRx.MatchString(raw) {
		return 0, internalErr("invalid target PID: must be an integer between 1 and 4294967295")
	}
	n, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || n == 0 {
		return 0, internalErr("invalid target PID: must be an integer between 1 and 4294967295")
	}
	return uint32(n), nil
}

// ValidateSessionID strictly validates a session or conversation UUID/token (never freeform text or flags).
func ValidateSessionID(sessionID string) error {
	if !validSessionIDRx.MatchString(sessionID) || strings.Contains(sessionID, "..") {
		return internalErr("invalid session ID: must start with a letter or digit and contain only letters, digits, '.', '_' or '-' (max 128 characters)")
	}
	return nil
}

func isOlderCLITargetFlagError(raw string) bool {
	low := strings.ToLower(raw)
	if !strings.Contains(low, "target-pid") && !strings.Contains(low, "target-session") {
		return false
	}
	for _, needle := range []string{
		"unrecognized arguments",
		"unrecognized option",
		"unrecognized flag",
		"unknown flag",
		"unknown option",
		"flag provided but not defined",
		"no such option",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func isOlderCLIPullHarnessError(raw string) bool {
	low := strings.ToLower(raw)
	if !strings.Contains(low, "--harness") {
		return false
	}
	if strings.Contains(low, "claude-attach") && strings.Contains(low, "agy-attach") {
		return true
	}
	for _, needle := range []string{
		"unrecognized",
		"unknown",
		"not defined",
		"no such option",
		"unsupported",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func extractCLIVersionToken(raw string) string {
	s := SanitizeOutputWithLimit(raw, 256)
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	first := strings.TrimSpace(fields[0])
	if strings.EqualFold(first, "dev") || strings.HasPrefix(strings.ToLower(first), "0.0.0") {
		return first
	}
	if m := semverRx.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return first
}

const (
	// MinCLIVersionOneWayNoReplies is the a4sx version this choice needs:
	// `--one-way` together with `--no-replies`.
	MinCLIVersionOneWayNoReplies  = "1.1.0"
	textA4sxTooOldOneWayNoReplies = `This a4sx is too old for "Message only" with One way. Update a4sx first. Nothing was changed.`
)

// cliVersionBelow reports whether detected is a known released CLI version strictly older than minVer.
// Empty, "dev", "0.0.0-go", and other unversioned builds return false so local dev builds remain allowed.
func cliVersionBelow(detected, minVer string) bool {
	tok := extractCLIVersionToken(detected)
	if tok == "" {
		return false
	}
	pa := parseSemverCore(tok)
	pb := parseSemverCore(minVer)
	if pa == nil || pb == nil {
		return false
	}
	if pa[0] == 0 && pa[1] == 0 && pa[2] == 0 {
		return false
	}
	return compareSemverCore(tok, minVer) < 0
}

// cliVersionUnknownOrBelow reports whether detected is empty, unparseable, unversioned
// (such as "dev" or "0.0.0-go"), or has a numeric X.Y.Z core strictly older than minVer.
// Prerelease suffixes on minVer or newer (such as "1.0.7-candidate.1") pass because
// cliVersionBelow compares only the X.Y.Z core.
func cliVersionUnknownOrBelow(detected, minVer string) bool {
	tok := extractCLIVersionToken(detected)
	if tok == "" {
		return true
	}
	pa := parseSemverCore(tok)
	pb := parseSemverCore(minVer)
	if pa == nil || pb == nil {
		return true
	}
	if pa[0] == 0 && pa[1] == 0 && pa[2] == 0 {
		return true
	}
	return cliVersionBelow(tok, minVer)
}

func (r *ActionRunner) detectCLIVersion(ctx context.Context) string {
	if r == nil {
		return ""
	}
	if r.CLIVersionFn != nil {
		return strings.TrimSpace(r.CLIVersionFn(ctx))
	}
	if r.RunCmd != nil {
		return ""
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if out, err := r.execDirect(probeCtx, []string{"__version-plain"}); err == nil {
		if v := extractCLIVersionToken(string(out.Stdout)); v != "" {
			return v
		}
	}
	if out, err := r.execDirect(probeCtx, []string{"--version"}); err == nil {
		if v := extractCLIVersionToken(string(out.Stdout)); v != "" {
			return v
		}
	}
	return ""
}

func cliTooOldAttachResult(res ActionResult, minVer string, t0 time.Time) ActionResult {
	res.Status = ActionStatusUnavailable
	res.NeedsFallback = true
	res.Summary = TextA4sxTooOldToAttach
	res.Error = ""
	if res.Data == nil {
		res.Data = map[string]any{}
	}
	res.Data["reason_code"] = AddChatReasonCLITooOld
	res.Data["min_cli_version"] = minVer
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}

func (r *ActionRunner) missingNativeCLIForAttach() bool {
	if r == nil {
		return true
	}
	if r.CLI.IsNative() {
		return false
	}
	if r.RunCmd != nil {
		return strings.TrimSpace(r.CLI.Script) != ""
	}
	return true
}

func (r *ActionRunner) cliNeedsNativeAttachResult(res ActionResult, t0 time.Time) ActionResult {
	res.Status = ActionStatusUnavailable
	res.NeedsFallback = true
	res.Summary = TextAttachNeedsNativeCLI
	if r != nil {
		if dir := r.installDir(); dir != "" {
			if _, err := os.Lstat(filepath.Join(dir, installManifestFileName)); errors.Is(err, os.ErrNotExist) {
				res.Summary = TextAttachNeedsNativeInstall
			}
		}
	}
	res.Error = ""
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}

func extractAttachTargetState(data map[string]any) (*bool, string) {
	if data == nil {
		return nil, ""
	}
	var pluginLoaded *bool
	if v, ok := data["plugin_loaded"]; ok {
		if b, isBool := v.(bool); isBool {
			val := b
			pluginLoaded = &val
		}
	}
	var inboundState string
	if s, ok := data["inbound_host_state"].(string); ok {
		switch strings.TrimSpace(s) {
		case "held_by_host", "refused_by_host":
			inboundState = strings.TrimSpace(s)
		}
	}
	return pluginLoaded, inboundState
}

func validateCellRef(ref string) error {
	if isCellName(ref) || validInstanceIDRx.MatchString(ref) {
		return nil
	}
	return internalErr("invalid cell reference: must be a valid cell name or ins_... instance ID")
}

func exeMatchesHarness(exeBase, harness string) bool {
	e := strings.ToLower(strings.TrimSpace(exeBase))
	h := strings.ToLower(strings.TrimSpace(harness))
	if e == "" || h == "" {
		return false
	}
	switch {
	case IsAgyHarness(h):
		return e == "antigravity.exe"
	case IsCursorHarness(h):
		return e == "cursor.exe"
	case IsOpenCodeHarness(h):
		return e == "opencode.exe" || e == "windowsterminal.exe" || e == "wt.exe"
	case IsCodexHarness(h):
		return e == "codex.exe" || e == "windowsterminal.exe" || e == "wt.exe"
	case IsChatGPTHarness(h):
		return e == "chatgpt.exe"
	case IsGrokHarness(h):
		return e == "grok.exe" || e == "windowsterminal.exe" || e == "wt.exe"
	case h == "claude-vscode" || strings.Contains(h, "vscode"):
		return e == "code.exe" || e == "code - insiders.exe"
	case h == "claude-desktop":
		return e == "claude.exe"
	case IsClaudeHarness(h):
		return e == "claude.exe" || e == "code.exe" || e == "code - insiders.exe" ||
			e == "windowsterminal.exe" || e == "wt.exe" || e == "powershell.exe" || e == "pwsh.exe"
	default:
		return false
	}
}

func scoreFocusWindow(exeBase, title, cellName, harness, folderBase string) int {
	score := 0
	if exeMatchesHarness(exeBase, harness) {
		score += 50
	}
	lowTitle := strings.ToLower(title)
	if cn := strings.ToLower(strings.TrimSpace(cellName)); cn != "" && strings.Contains(lowTitle, cn) {
		score += 40
	}
	if fb := strings.ToLower(strings.TrimSpace(folderBase)); fb != "" && strings.Contains(lowTitle, fb) {
		score += 30
	}
	return score
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateMeshPolicyPreset(preset string) error {
	switch preset {
	case "open", "own", "closed":
		return nil
	default:
		return internalErr("invalid policy preset: must be open, own, or closed")
	}
}

func validateTrafficParty(party string, allowWildcard bool) error {
	if allowWildcard && party == "*" {
		return nil
	}
	// "@me" goes on to a4sx, which refuses it in its own words.
	if strings.HasPrefix(party, "-") || !validTrafficPartyRx.MatchString(strings.TrimPrefix(party, "@")) {
		return errors.New("invalid traffic endpoint")
	}
	return nil
}

func trafficModeFlag(mode string) (string, bool) {
	switch mode {
	case "both":
		return "--both", true
	case "one_way":
		return "--one-way", true
	case "none":
		return "--none", true
	case "default":
		return "--default", true
	case "block":
		return "--block", true
	case "unblock":
		return "--unblock", true
	case "block_pair": // both directions: a block alone holds only From -> To
		return "--block", true
	case "unblock_pair":
		return "--unblock", true
	case "remove":
		return "--remove", true
	default:
		return "", false
	}
}

func (r *ActionRunner) runTimeout(ctx context.Context, d time.Duration) time.Duration {
	if r != nil && r.DefaultTimeout > 0 && r.DefaultTimeout != DefaultActionTimeout && r.DefaultTimeout < d {
		return r.DefaultTimeout
	}
	return d
}

// FocusSession brings the closest visible top-level window matching pid (or an ancestor/GUI sibling)
// or scored by harness, cellName, and folder title to the front on Windows.
func (r *ActionRunner) FocusSession(pid int, cellName, harness, folder string) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action: "focus-session",
	}
	cellName = strings.TrimSpace(cellName)
	harness = strings.TrimSpace(harness)
	folder = strings.TrimSpace(folder)
	if pid < 0 || (pid == 0 && cellName == "" && harness == "" && folder == "") {
		res.Status = ActionStatusError
		res.Summary = "Invalid focus target"
		res.Error = InternalError("specify a positive process ID or a cell name, harness, or folder")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	var err error
	switch {
	case r != nil && r.FocusWindowFunc != nil:
		err = r.FocusWindowFunc(pid, cellName, harness, folder)
	case r != nil && r.FocusPIDFunc != nil:
		err = r.FocusPIDFunc(pid)
	default:
		err = focusSessionWindow(pid, cellName, harness, folder)
	}
	res.TookMS = time.Since(t0).Milliseconds()
	if err != nil {
		if errors.Is(err, errFocusUnsupported) {
			res.Status = ActionStatusUnavailable
			res.Unavailable = true
			res.Summary = errFocusUnsupported.Error()
			return res
		}
		res.Status = ActionStatusError
		res.Summary = TextCouldntBringSessionWindowToThe
		res.Error = SanitizeOutputWithLimit(err.Error(), 256)
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = TextBroughtSessionWindowToTheFront
	return res
}

// CreateMesh creates a new mesh via `<a4sx> mesh create <name> [--description <desc>] [--policy <policy>] --json`.
func (r *ActionRunner) CreateMesh(ctx context.Context, name, description, policy string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "create-mesh", CLISource: r.cliSource()}

	if !validMeshNameRx.MatchString(name) {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh name"
		res.Error = TextMeshNameRule
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	desc := strings.TrimSpace(description)
	if strings.ContainsAny(desc, "\r\n\x00") || utf8.RuneCountInString(desc) > 280 {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh description"
		res.Error = InternalError("description must be a single line of at most 280 characters")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if policy != "" {
		if err := validateMeshPolicyPreset(policy); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid mesh policy"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}

	args := []string{"mesh", "create", name}
	if desc != "" {
		args = append(args, "--description", desc)
	}
	if policy != "" {
		args = append(args, "--policy", policy)
	}
	args = append(args, "--json")

	out, err := r.run(ctx, r.runTimeout(ctx, 60*time.Second), args)
	return mayHaveGoneThrough(r.finishJSONAction(ctx, res, out, err, t0, fmt.Sprintf("Created mesh %s", name), "Couldn't create mesh", "Couldn't create mesh"))
}

func validateMeshIDOrStandalone(meshID string) error {
	if meshID == "standalone" {
		return nil
	}
	return ValidateMeshID(meshID)
}

const (
	minMeshCellTTLMinutes = 5
	maxMeshCellTTLMinutes = 60
)

// CreateCell creates a new cell via `<a4sx> mesh cell create <meshID> <cellName>`, redacting any one-time pairing codes.
func (r *ActionRunner) CreateCell(ctx context.Context, meshID, cellName string) ActionResult {
	return r.CreateCellWithTTL(ctx, meshID, cellName, 0)
}

// CreateCellWithTTL creates a new cell via `<a4sx> mesh cell create <meshID> <cellName> [--ttl MIN]`,
// redacting any one-time pairing codes. ttlMinutes == 0 uses the server default (15 minutes).
func (r *ActionRunner) CreateCellWithTTL(ctx context.Context, meshID, cellName string, ttlMinutes int) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "create-cell", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if !validNewCellNameRx.MatchString(cellName) {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = TextCellNameRule
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if ttlMinutes != 0 && (ttlMinutes < minMeshCellTTLMinutes || ttlMinutes > maxMeshCellTTLMinutes) {
		res.Status = ActionStatusError
		res.Summary = "Invalid code lifetime"
		res.Error = fmt.Sprintf("Enter a code lifetime between %d and %d minutes.", minMeshCellTTLMinutes, maxMeshCellTTLMinutes)
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.Cell = cellName

	args := []string{"mesh", "cell", "create", meshID, cellName}
	if ttlMinutes != 0 {
		args = append(args, "--ttl", strconv.Itoa(ttlMinutes))
	}
	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	res.ExitCode = out.ExitCode
	res.Output = scrubCellPairingSecrets(r.combineSanitized(out.Stdout, out.Stderr))
	res.TookMS = time.Since(t0).Milliseconds()

	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		switch st {
		case ActionStatusTimeout:
			res.Summary = fmt.Sprintf("Couldn't create cell %s", cellName)
			res.Error = TextMayHaveGoneThroughAnyway + " " + browserConfirmationTimeoutMsg
		case ActionStatusCancelled:
			res.Summary = "Canceled"
			res.Error = ""
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
			res.Error = scrubCellPairingSecrets(errMsg)
		default:
			if first := firstNonEmptyLine(res.Output); first != "" {
				errMsg = first
			}
			res.Error = scrubCellPairingSecrets(errMsg)
			res.Summary = fmt.Sprintf("Couldn't create cell %s", cellName)
		}
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = fmt.Sprintf(MsgCellCreatedTemplate, cellName)
	res.Stays = true // it says where the only copy of the code is
	return res
}

func scrubCellPairingSecrets(s string) string {
	if s == "" {
		return ""
	}
	s = standaloneCodeTokRx.ReplaceAllString(s, "code: [REDACTED]")
	return SanitizeOutput(s)
}

// RenameCell renames a cell via `<a4sx> mesh cell rename <oldName> <newName> [--mesh <meshID>] --wait`.
func (r *ActionRunner) RenameCell(ctx context.Context, oldName, newName, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "rename-cell", CLISource: r.cliSource()}

	if err := ValidateCellName(oldName); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if !validNewCellNameRx.MatchString(newName) {
		res.Status = ActionStatusError
		res.Summary = fmt.Sprintf("Couldn't rename cell %s", oldName)
		res.Error = TextCellNameRule
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if meshID != "" {
		if err := ValidateMeshID(meshID); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid mesh ID"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	res.Cell = newName

	args := []string{"mesh", "cell", "rename", oldName, newName}
	if meshID != "" {
		args = append(args, "--mesh", meshID)
	}
	args = append(args, "--wait")
	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Renamed cell %s to %s", oldName, newName), fmt.Sprintf("Couldn't rename cell %s", oldName), fmt.Sprintf("Couldn't rename cell %s", oldName)))
}

// ForgetCell removes local/registry cell tracking via `<a4sx> mesh cell forget <cellName> [--mesh <meshID|standalone>]`.
func (r *ActionRunner) ForgetCell(ctx context.Context, cellName, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "forget-cell", CLISource: r.cliSource()}

	if err := ValidateCellName(cellName); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if meshID != "" {
		if err := validateMeshIDOrStandalone(meshID); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid mesh ID"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	res.Cell = cellName

	args := []string{"mesh", "cell", "forget", cellName}
	if meshID != "" {
		args = append(args, "--mesh", meshID)
	}
	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), args)
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Forgot cell %s", cellName), TextForgettingCellTimedOut, fmt.Sprintf("Couldn't forget cell %s", cellName)))
}

// StopCellInMesh stops a local cell via `<a4sx> mesh cell stop <cellName> [--mesh <meshID|standalone>]`.
func (r *ActionRunner) StopCellInMesh(ctx context.Context, cellName, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "stop", CLISource: r.cliSource()}

	if err := ValidateCellName(cellName); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if meshID != "" {
		if err := validateMeshIDOrStandalone(meshID); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid mesh ID"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	res.Cell = cellName

	args := []string{"mesh", "cell", "stop", cellName}
	if meshID != "" {
		args = append(args, "--mesh", meshID)
	}
	out, err := r.run(ctx, r.defaultTimeout(), args)
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		if st == ActionStatusError {
			errMsg = plainCLIErrorLine(res.Output, fmt.Sprintf(TextCouldntStopCell, cellName))
		}
		res.Error = errMsg
		switch st {
		case ActionStatusTimeout:
			res.Summary, res.Error = fmt.Sprintf(TextStoppingCellTimedOut, cellName), TextMayHaveGoneThroughAnyway
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
		default:
			res.Summary = fmt.Sprintf(TextCouldntStopCell, cellName)
		}
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = fmt.Sprintf("Stopped cell %s", cellName)
	return res
}

// DetachCell detaches a stopped cell from this computer while keeping its stored key via
// `<a4sx> cell detach --as <cellName> [--mesh <meshID|standalone>] --json`.
func (r *ActionRunner) DetachCell(ctx context.Context, cellName, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "detach-cell", CLISource: r.cliSource()}

	if err := ValidateCellName(cellName); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if meshID != "" {
		if err := validateMeshIDOrStandalone(meshID); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid mesh ID"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	res.Cell = cellName

	args := []string{"cell", "detach", "--as", cellName}
	if meshID != "" {
		args = append(args, "--mesh", meshID)
	}
	args = append(args, "--json")
	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), args)
	return mayHaveGoneThrough(r.finishJSONAction(ctx, res, out, err, t0, fmt.Sprintf("Detached cell %s", cellName), fmt.Sprintf("Detaching cell %s timed out", cellName), fmt.Sprintf("Couldn't detach cell %s", cellName)))
}

// ListMeshPeers queries `<a4sx> mesh peers <meshID> [--cell <cellRef>] --json` to list all cells
// in a mesh (including other people's cells) and optional per-peer access state relative to cellRef.
func (r *ActionRunner) ListMeshPeers(ctx context.Context, meshID, cellRef string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-peers-list", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	cellRef = strings.TrimSpace(cellRef)
	if cellRef != "" {
		if err := validateCellRef(cellRef); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid cell reference"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}

	args := []string{"mesh", "peers", meshID}
	if cellRef != "" {
		args = append(args, "--cell", cellRef)
	}
	args = append(args, "--json")
	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), args)
	return r.finishJSONAction(ctx, res, out, err, t0, "Loaded mesh peers", "Loading mesh peers timed out", "Couldn't load mesh peers")
}

// GetMeshPolicy queries `<a4sx> mesh policy <meshID> --json` and adds a4sx's own table of who can talk to whom
// ("matrix"), or what to say in its place ("matrix_fault", "matrix_reason").
func (r *ActionRunner) GetMeshPolicy(ctx context.Context, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	timeout := r.runTimeout(ctx, 30*time.Second)
	// Not --export: it leaves out the preset.
	out, err := r.run(ctx, timeout, []string{"mesh", "policy", meshID, "--json"})
	parsed, jsonErr := decodeSanitizedJSONObject(out.Stdout)
	if err != nil || jsonErr != nil || len(parsed) == 0 {
		return r.finishJSONAction(ctx, res, out, err, t0, "Loaded mesh policy", TextLoadingTrafficRulesTimedOut, TextCouldntLoadTrafficRules)
	}

	res.OK = true
	res.Status = ActionStatusOK
	res.Data = parsed
	res.ExitCode = out.ExitCode
	res.Summary = "Loaded mesh policy"
	if pretty, mErr := json.MarshalIndent(parsed, "", "  "); mErr == nil {
		res.Output = SanitizeOutputWithLimit(string(pretty), r.maxOutputBytes())
	}
	table, fault, reason := r.trafficTable(ctx, timeout, meshID)
	if table != nil {
		parsed["matrix"] = table
	} else {
		parsed["matrix_fault"], parsed["matrix_reason"] = fault, reason
	}
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}

// maxTrafficTableBytes: the table has a line for every pair of cells.
const maxTrafficTableBytes = 8 << 20

type trafficTable struct {
	V      int           `json:"v"`
	Preset string        `json:"preset"`
	Cells  []trafficCell `json:"cells"`
	Rows   []trafficRow  `json:"rows"`
}

type trafficCell struct {
	ID   string `json:"instance_id"`
	Name string `json:"name"`
	Own  bool   `json:"own"`
}

// trafficRow: Blocked is there (also when empty) only for owners and admins.
type trafficRow struct {
	Src     string         `json:"src"`
	Out     []trafficPair  `json:"out"`
	Blocked *[]trafficPair `json:"blocked,omitempty"`
}

type trafficPair struct {
	Dst   string   `json:"dst"`
	Caps  []string `json:"caps,omitempty"`
	Both  bool     `json:"both,omitempty"`
	SetBy string   `json:"set_by,omitempty"`
}

// trafficTable is what `<a4sx> mesh policy <meshID> --show-matrix --json` says about every pair, or, when there is no
// whole answer the app knows, the text to show in its place and a4sx's reason.
func (r *ActionRunner) trafficTable(ctx context.Context, timeout time.Duration, meshID string) (*trafficTable, string, string) {
	out, err := r.run(withStdoutLimit(ctx, maxTrafficTableBytes), timeout, []string{"mesh", "policy", meshID, "--show-matrix", "--json"})
	if err != nil {
		said := r.combineSanitized(out.Stdout, out.Stderr)
		st, _, reason := classifyRunError(ctx, err)
		if st == ActionStatusError {
			if isSubcommandUnavailableText(strings.ToLower(said)) {
				return nil, TextTrafficTableNeedsUpdate, ""
			}
			if _, jsonErr := decodeSanitizedJSONObject(out.Stdout); jsonErr != nil {
				reason = jsonErr.Error()
			} else if len(out.Stderr) > 0 {
				reason = plainAnswer(string(out.Stderr))
			}
		}
		return nil, TextCouldntLoadTrafficTable, reason
	}
	var t trafficTable
	if out.Truncated || json.Unmarshal(out.Stdout, &t) != nil {
		return nil, TextCouldntLoadTrafficTable, TextAnswerNotReadable
	}
	if t.V != 1 || t.Rows == nil {
		return nil, TextTrafficTableNeedsUpdate, ""
	}
	for i := range t.Cells {
		t.Cells[i].Name = SanitizeOutputWithLimit(t.Cells[i].Name, 256)
	}
	return &t, "", ""
}

// SetMeshPolicyPreset applies an open/own/closed preset via `<a4sx> mesh policy <meshID> <preset> --wait`.
func (r *ActionRunner) SetMeshPolicyPreset(ctx context.Context, meshID, preset string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-preset", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if err := validateMeshPolicyPreset(preset); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid policy preset"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), []string{"mesh", "policy", meshID, preset, "--wait"})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf(TextTrafficPresetChangedTo, preset), TextChangingTrafficPresetTimedOut, TextCouldntChangeTrafficPreset))
}

// SetMeshTrafficRule updates a traffic rule via `<a4sx> mesh permit <meshID> <from> <to> <flag> --wait --json`.
func (r *ActionRunner) SetMeshTrafficRule(ctx context.Context, meshID, from, to, mode string) ActionResult {
	return r.SetMeshTrafficRuleNoReplies(ctx, meshID, from, to, mode, false)
}

// SetMeshTrafficRuleNoReplies updates a traffic rule via `<a4sx> mesh permit`, optionally restricting
// grants to message-only (`--no-replies`). Supports `both` (`--both --no-replies`) and `one_way`
// (`--one-way --no-replies`, supported since PR #4463).
func (r *ActionRunner) SetMeshTrafficRuleNoReplies(ctx context.Context, meshID, from, to, mode string, noReplies bool) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-traffic-rule", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if err := validateTrafficParty(from, true); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid source endpoint"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if err := validateTrafficParty(to, true); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid target endpoint"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	flag, ok := trafficModeFlag(mode)
	if !ok {
		res.Status = ActionStatusError
		res.Summary = TextCouldntUpdateTrafficRule
		res.Error = InternalError("mode must be one of both, one_way, none, default, block, unblock, block_pair, unblock_pair, or remove")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if noReplies && mode != "both" && mode != "one_way" {
		res.Status = ActionStatusError
		res.Summary = TextCouldntUpdateTrafficRule
		res.Error = "No-replies only applies to Both ways or One way rules."
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if noReplies && mode == "one_way" && cliVersionUnknownOrBelow(r.detectCLIVersion(ctx), MinCLIVersionOneWayNoReplies) {
		res = cliTooOldAttachResult(res, MinCLIVersionOneWayNoReplies, t0)
		res.Summary = textA4sxTooOldOneWayNoReplies
		return res
	}

	args := []string{"mesh", "permit", meshID, from, to, flag}
	arrow := "→"
	if mode == "block_pair" || mode == "unblock_pair" {
		args = append(args, "--both")
		arrow = "↔"
	}
	if noReplies {
		args = append(args, "--no-replies")
	}
	args = append(args, "--wait", "--json")

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	res = r.finishJSONAction(ctx, res, out, err, t0, fmt.Sprintf("Updated traffic rule (%s %s %s)", from, arrow, to), TextUpdatingTrafficRuleTimedOut, TextCouldntUpdateTrafficRule)
	saved, _ := res.Data["saved"].(map[string]any) // the server's own answer stands in it
	same, _ := res.Data["unchanged"].(bool)
	savedSame, _ := saved["unchanged"].(bool)
	if res.OK && (same || savedSame) { // nothing to remove, or it was so already: access is as before
		res.Status = ActionStatusUnchanged
		res.Summary = "Nothing was changed."
		if msg, _ := res.Data["message"].(string); strings.TrimSpace(msg) != "" {
			res.Summary = strings.TrimSpace(msg)
		}
	}
	return mayHaveGoneThrough(res)
}

// ExplainMeshTraffic runs `<a4sx> mesh policy <meshID> --explain <from> <to> --json` (non-wildcard endpoints).
func (r *ActionRunner) ExplainMeshTraffic(ctx context.Context, meshID, from, to string) ActionResult {
	return r.ExplainMeshTrafficWithCap(ctx, meshID, from, to, "")
}

// ExplainMeshTrafficWithCap runs `<a4sx> mesh policy <meshID> --explain <from> <to> [--cap message|reply] --json`.
func (r *ActionRunner) ExplainMeshTrafficWithCap(ctx context.Context, meshID, from, to, capName string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-policy-explain", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	from = strings.TrimSpace(from)
	to = strings.TrimSpace(to)
	if err := validateTrafficParty(from, false); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid source endpoint"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if err := validateTrafficParty(to, false); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid target endpoint"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	capName = strings.TrimSpace(capName)
	if capName != "" && capName != "message" && capName != "reply" {
		res.Status = ActionStatusError
		res.Summary = "Invalid capability"
		res.Error = "Capability must be message or reply."
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	args := []string{"mesh", "policy", meshID, "--explain", from, to}
	if capName != "" {
		args = append(args, "--cap", capName)
	}
	args = append(args, "--json")
	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), args)
	res = r.finishJSONAction(ctx, res, out, err, t0, fmt.Sprintf("Explained traffic (%s → %s)", from, to), TextExplainingTrafficTimedOut, "Couldn't explain traffic")
	if capName != "" && res.OK && res.Data != nil {
		if exp, ok := res.Data["explain"].(map[string]any); ok {
			if dec, ok := exp["decision"].(string); ok && dec != "" {
				res.Summary = fmt.Sprintf("%s %s → %s: %s", capName, from, to, dec)
			}
		}
	}
	return res
}

// ListMeshInvites lists mesh invites via `<a4sx> mesh invite <meshID> --list --json`.
func (r *ActionRunner) ListMeshInvites(ctx context.Context, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-invites-list", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), []string{"mesh", "invite", meshID, "--list", "--json"})
	return r.finishJSONAction(ctx, res, out, err, t0, TextLoadedMeshInvites, TextLoadingInvitesTimedOut, TextCouldntLoadInvites)
}

// CreateMeshInvite creates an invite via `<a4sx> mesh invite <meshID> [...] --wait`.
func (r *ActionRunner) CreateMeshInvite(ctx context.Context, meshID, role, email string, maxUses int, expires, note string, isPublic bool) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-invite-create", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if role != "" && role != "member" && role != "admin" {
		res.Status = ActionStatusError
		res.Summary = "Invalid invite role"
		res.Error = InternalError("role must be member or admin")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	email = strings.TrimSpace(email)
	if email != "" {
		if len(email) > 120 || strings.HasPrefix(email, "-") || !validInviteEmailRx.MatchString(email) {
			res.Status = ActionStatusError
			res.Summary = "Invalid invite email"
			res.Error = TextEnterAValidEmail
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	if isPublic && (email != "" || role == "admin") {
		res.Status = ActionStatusError
		res.Summary = "Invalid public invite"
		res.Error = TextPublicLinkLimits
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	maxAllowed := 50
	if isPublic {
		maxAllowed = 5000
	}
	if maxUses < 0 || maxUses > maxAllowed {
		res.Status = ActionStatusError
		res.Summary = "Invalid max uses"
		res.Error = fmt.Sprintf(TextMaxUsesRange, maxAllowed)
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	expires = strings.TrimSpace(expires)
	if expires != "" && !validInviteExpRx.MatchString(expires) {
		res.Status = ActionStatusError
		res.Summary = "Invalid expiry"
		res.Error = TextExpiresExample
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	note = strings.TrimSpace(note)
	if hasControlRune(note) || utf8.RuneCountInString(note) > 140 {
		res.Status = ActionStatusError
		res.Summary = "Invalid invite note"
		res.Error = InternalError("note must not contain control characters and must be at most 140 characters")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	args := []string{"mesh", "invite", meshID}
	if role != "" {
		args = append(args, "--role", role)
	}
	if email != "" {
		args = append(args, "--email", email)
	}
	if maxUses > 0 {
		args = append(args, "--max-uses", strconv.Itoa(maxUses))
	}
	if expires != "" {
		args = append(args, "--expires", expires)
	}
	if note != "" {
		args = append(args, "--note", note)
	}
	if isPublic {
		args = append(args, "--public")
	}
	args = append(args, "--wait")

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	created := mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, "Created mesh invite", TextCreatingMeshInviteTimedOut, TextCouldntCreateMeshInvite))
	if created.OK {
		if data := extractInviteShareData(string(out.Stdout)); len(data) > 0 {
			created.Data = data
		}
	}
	return created
}

var (
	inviteHTTPSURLRx = regexp.MustCompile(`https://[^\s"'<>)\]]+`)
	inviteIDTokRx    = regexp.MustCompile(`\binv_[A-Za-z0-9]+\b`)
	inviteCodeTokRx  = regexp.MustCompile(`\ba4sx_minv_[A-Za-z0-9_-]{16,128}\b`)
)

// extractInviteShareData pulls returned invite share fields strictly into ActionResult.Data
// without echoing or writing them into logs, Summary, or Output.
func extractInviteShareData(raw string) map[string]any {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	data := map[string]any{}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &parsed); err == nil && parsed != nil {
		for _, k := range []string{"url", "invite_url", "code", "invite_id"} {
			if s, ok := parsed[k].(string); ok {
				s = strings.TrimSpace(s)
				if s == "" {
					continue
				}
				if (k == "url" || k == "invite_url") && !strings.HasPrefix(s, "https://") {
					continue
				}
				data[k] = s
			}
		}
		if len(data) > 0 {
			return data
		}
	}
	if u := inviteHTTPSURLRx.FindString(raw); u != "" {
		u = strings.TrimRight(u, ".,;:")
		if strings.HasPrefix(u, "https://") && (strings.Contains(strings.ToLower(u), "invite") || strings.Contains(u, "a4sx_minv_")) {
			data["url"] = u
		}
	}
	if c := inviteCodeTokRx.FindString(raw); c != "" {
		data["code"] = c
	}
	if id := inviteIDTokRx.FindString(raw); id != "" {
		data["invite_id"] = id
	}
	if len(data) == 0 {
		return nil
	}
	return data
}

// RevokeMeshInvite revokes an invite via `<a4sx> mesh invite <meshID> --revoke <inviteID>`.
func (r *ActionRunner) RevokeMeshInvite(ctx context.Context, meshID, inviteID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-invite-revoke", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if !validInviteIDRx.MatchString(inviteID) {
		res.Status = ActionStatusError
		res.Summary = "Invalid invite ID"
		res.Error = InternalError("invite ID must start with inv_ followed by letters and digits only")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), []string{"mesh", "invite", meshID, "--revoke", inviteID})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Revoked invite %s", inviteID), TextRevokingInviteTimedOut, "Couldn't revoke invite"))
}

// GetMeshSettings queries mesh delivery settings via `<a4sx> mesh settings <meshID> --json`.
func (r *ActionRunner) GetMeshSettings(ctx context.Context, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-settings-get", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), []string{"mesh", "settings", meshID, "--json"})
	return r.finishJSONAction(ctx, res, out, err, t0, TextLoadedMeshSettings, TextLoadingMeshSettingsTimedOut, TextCouldntLoadMeshSettings)
}

// SetMeshSettings updates mesh settings via `<a4sx> mesh settings <meshID> [--delivery-ttl <ttl>] [--offline <mode>] --wait`.
func (r *ActionRunner) SetMeshSettings(ctx context.Context, meshID, deliveryTTL, offlineMode string) ActionResult {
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
	if deliveryTTL == "" && offlineMode == "" {
		res.Status = ActionStatusError
		res.Summary = "No settings provided"
		res.Error = InternalError("specify at least one setting (delivery TTL or offline mode)")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if deliveryTTL != "" && !validDeliveryTTLRx.MatchString(deliveryTTL) {
		res.Status = ActionStatusError
		res.Summary = "Invalid delivery TTL"
		res.Error = TextDeliveryTimeRange
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if offlineMode != "" && offlineMode != "drop" && offlineMode != "queue" {
		res.Status = ActionStatusError
		res.Summary = "Invalid offline mode"
		res.Error = InternalError("offline mode must be drop or queue")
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
	args = append(args, "--wait")

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, "Updated mesh settings", TextUpdatingMeshSettingsTimedOut, TextCouldntUpdateMeshSettings))
}

// ListMeshRequests lists pending join requests via `<a4sx> mesh requests <meshID> --status pending --json`.
func (r *ActionRunner) ListMeshRequests(ctx context.Context, meshID string) ActionResult {
	return r.ListMeshRequestsWithStatus(ctx, meshID, "pending")
}

func validateRequestStatusFilter(status string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(status))
	if s == "" {
		return "pending", nil
	}
	switch s {
	case "pending", "approved", "denied", "withdrawn", "expired":
		return s, nil
	default:
		return "", internalErr("invalid request status filter: must be pending, approved, denied, withdrawn, or expired")
	}
}

// ListMeshRequestsWithStatus lists join requests filtered by status via `<a4sx> mesh requests <meshID> --status <status> --json`.
func (r *ActionRunner) ListMeshRequestsWithStatus(ctx context.Context, meshID, statusFilter string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-requests-list", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	st, err := validateRequestStatusFilter(statusFilter)
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid request status"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), []string{"mesh", "requests", meshID, "--status", st, "--json"})
	return r.finishJSONAction(ctx, res, out, err, t0, TextLoadedJoinRequests, TextLoadingJoinRequestsTimedOut, TextCouldntLoadJoinRequests)
}

// WithdrawMeshRequest withdraws a pending join request via `<a4sx> mesh requests <meshID> --withdraw <requestID>`.
func (r *ActionRunner) WithdrawMeshRequest(ctx context.Context, meshID, requestID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-request-withdraw", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if !validRequestIDRx.MatchString(requestID) {
		res.Status = ActionStatusError
		res.Summary = "Invalid request ID"
		res.Error = InternalError("request ID must start with jrq_ followed by letters and digits only")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 45*time.Second), []string{"mesh", "requests", meshID, "--withdraw", requestID})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Withdrew request %s", requestID), TextWithdrawingRequestTimedOut, "Couldn't withdraw request"))
}

// GetMeshShow fetches the full mesh card via `<a4sx> mesh show <meshID> --json`.
func (r *ActionRunner) GetMeshShow(ctx context.Context, meshID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-show", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), []string{"mesh", "show", meshID, "--json"})
	return r.finishJSONAction(ctx, res, out, err, t0, "Loaded mesh details", TextLoadingMeshDetailsTimedOut, TextCouldntLoadMeshDetails)
}

func validateMemberStatusFilter(status string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(status))
	if s == "" {
		return "", nil
	}
	switch s {
	case "active", "pending", "removed", "revoked", "suspended":
		return s, nil
	default:
		return "", internalErr("invalid member status filter: must be active, pending, removed, revoked, or suspended")
	}
}

// ListMeshMembers lists members of a mesh via `<a4sx> mesh members <meshID> [--status <status>] --json`.
func (r *ActionRunner) ListMeshMembers(ctx context.Context, meshID, statusFilter string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-members-list", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	st, err := validateMemberStatusFilter(statusFilter)
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid member status"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	args := []string{"mesh", "members", meshID}
	if st != "" {
		args = append(args, "--status", st)
	}
	args = append(args, "--json")

	out, err := r.run(ctx, r.runTimeout(ctx, 30*time.Second), args)
	return r.finishJSONAction(ctx, res, out, err, t0, "", TextLoadingMeshMembersTimedOut, TextCouldntLoadMeshMembers)
}

// trimInviteWrappers strips outer quotes, brackets, and trailing chat/mail punctuation
// so invites copied from Slack/email/Markdown work on the first try.
func trimInviteWrappers(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimLeft(s, `"'`+"`"+`<([«“”‘’‹`)
	s = strings.TrimRight(s, `.,;:!?)]}>'"`+"`"+`»“”‘’›…`)
	return strings.TrimSpace(s)
}

func isLoopbackInviteHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// extractInviteSecret validates an invite code (`a4sx_minv_...`) or invite URL (`...#<secret>`)
// without ever echoing the raw input in errors.
func extractInviteSecret(raw string) (string, error) {
	if len(raw) > 4096 || !utf8.ValidString(raw) || strings.ContainsRune(raw, '\ufeff') {
		return "", errors.New(TextEnterValidInviteCodeOrLink)
	}
	// Allow outer spaces/tabs/newlines from clipboard copies; embedded control runes are still refused.
	s := strings.Trim(raw, " \t\r\n")
	if hasControlRune(s) {
		return "", errors.New(TextEnterValidInviteCodeOrLink)
	}
	if s == "" {
		return "", errors.New(TextEnterInviteCodeOrLink)
	}
	s = trimInviteWrappers(s)
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		prefix := trimInviteWrappers(s[:idx])
		u, err := url.Parse(prefix)
		if err != nil || u.Host == "" || u.User != nil {
			return "", errors.New(TextEnterValidInviteCodeOrLink)
		}
		schemeOK := strings.EqualFold(u.Scheme, "https") || (strings.EqualFold(u.Scheme, "http") && isLoopbackInviteHost(u.Hostname()))
		if !schemeOK {
			return "", errors.New(TextEnterValidInviteCodeOrLink)
		}
		s = trimInviteWrappers(s[idx+1:])
	}
	if !validInviteSecretRx.MatchString(s) {
		return "", errors.New(TextEnterValidInviteCodeOrLink)
	}
	return s, nil
}

// PreviewMeshInvite previews an invite via `<a4sx> mesh join - --preview --json`,
// passing the secret on stdin so it never appears in process argv.
func (r *ActionRunner) PreviewMeshInvite(ctx context.Context, target string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-invite-preview", CLISource: r.cliSource()}

	secret, err := extractInviteSecret(target)
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid invite"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(withStdin(ctx, secret+"\n"), r.runTimeout(ctx, 30*time.Second), []string{"mesh", "join", "-", "--preview", "--json"})
	return r.finishJSONAction(ctx, res, out, err, t0, "Invite verified", TextCheckingInviteTimedOut, "Couldn't check invite")
}

// JoinMeshByInvite redeems an invite via `<a4sx> mesh join - --yes --json --wait`,
// passing the secret on stdin so it never appears in process argv.
func (r *ActionRunner) JoinMeshByInvite(ctx context.Context, target string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-join-invite", CLISource: r.cliSource()}

	secret, err := extractInviteSecret(target)
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid invite"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(withStdin(ctx, secret+"\n"), r.runTimeout(ctx, 120*time.Second), []string{"mesh", "join", "-", "--yes", "--json", "--wait"})
	return mayHaveGoneThrough(r.finishJSONAction(ctx, res, out, err, t0, "Joined mesh", TextJoiningMeshTimedOut, "Couldn't join mesh"))
}

// RequestJoinMesh sends a join request via `<a4sx> mesh join <meshRef> --request [--message <msg>] --yes --json --wait`.
func (r *ActionRunner) RequestJoinMesh(ctx context.Context, meshRef, message string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-join-request", CLISource: r.cliSource()}

	ref := strings.TrimSpace(meshRef)
	if !validMeshIDRx.MatchString(ref) && !validMeshNameRx.MatchString(ref) {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh"
		res.Error = TextEnterValidMeshIDOrName
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	msg := strings.TrimSpace(message)
	if msg != "" {
		if strings.HasPrefix(msg, "-") || hasControlRune(msg) || utf8.RuneCountInString(msg) > 280 {
			res.Status = ActionStatusError
			res.Summary = "Invalid message"
			if strings.HasPrefix(msg, "-") {
				res.Error = TextJoinRequestMessageNoLeadingHyphen
			} else {
				res.Error = TextJoinRequestMessageTooLong
			}
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}

	args := []string{"mesh", "join", ref, "--request"}
	if msg != "" {
		args = append(args, "--message", msg)
	}
	args = append(args, "--yes", "--json", "--wait")

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	return mayHaveGoneThrough(r.finishJSONAction(ctx, res, out, err, t0, "Join request sent", TextSendingJoinRequestTimedOut, TextCouldntSendJoinRequest))
}

// ApproveMeshRequest approves a join request via `<a4sx> mesh approve <meshID> <requestID> --wait`.
func (r *ActionRunner) ApproveMeshRequest(ctx context.Context, meshID, requestID string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-request-approve", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if !validRequestIDRx.MatchString(requestID) {
		res.Status = ActionStatusError
		res.Summary = "Invalid request ID"
		res.Error = InternalError("request ID must start with jrq_ followed by letters and digits only")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), []string{"mesh", "approve", meshID, requestID, "--wait"})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Approved request %s", requestID), TextApprovingRequestTimedOut, "Couldn't approve request"))
}

// DenyMeshRequest denies a join request via `<a4sx> mesh approve <meshID> <requestID> --deny [--reason <reason>] --wait`.
func (r *ActionRunner) DenyMeshRequest(ctx context.Context, meshID, requestID, reason string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-request-deny", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if !validRequestIDRx.MatchString(requestID) {
		res.Status = ActionStatusError
		res.Summary = "Invalid request ID"
		res.Error = InternalError("request ID must start with jrq_ followed by letters and digits only")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	reason = strings.TrimSpace(reason)
	if reason != "" {
		if strings.HasPrefix(reason, "-") || hasControlRune(reason) || utf8.RuneCountInString(reason) > 200 {
			res.Status = ActionStatusError
			res.Summary = "Invalid denial reason"
			if strings.HasPrefix(reason, "-") {
				res.Error = TextReasonCantStartWithAHyphen
			} else { // the field takes one line of at most 160 characters
				res.Error = InternalError("denial reason invalid")
			}
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}

	args := []string{"mesh", "approve", meshID, requestID, "--deny"}
	if reason != "" {
		args = append(args, "--reason", reason)
	}
	args = append(args, "--wait")

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Denied request %s", requestID), TextDenyingRequestTimedOut, "Couldn't deny request"))
}

// ApproveMeshCell approves a waiting cell via `<a4sx> mesh cell approve <meshID> <cellRef> --wait`.
func (r *ActionRunner) ApproveMeshCell(ctx context.Context, meshID, cellRef string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-cell-approve", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if err := validateCellRef(cellRef); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell reference"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.Cell = cellRef

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), []string{"mesh", "cell", "approve", meshID, cellRef, "--wait"})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Approved cell %s", cellRef), TextApprovingCellTimedOut, fmt.Sprintf("Couldn't approve cell %s", cellRef)))
}

// DenyMeshCell denies a waiting cell via `<a4sx> mesh cell deny <meshID> <cellRef> --yes --wait`.
func (r *ActionRunner) DenyMeshCell(ctx context.Context, meshID, cellRef string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-cell-deny", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if err := validateCellRef(cellRef); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell reference"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.Cell = cellRef

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), []string{"mesh", "cell", "deny", meshID, cellRef, "--yes", "--wait"})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Denied cell %s", cellRef), TextDenyingCellTimedOut, fmt.Sprintf("Couldn't deny cell %s", cellRef)))
}

// RevokeMeshCell revokes a cell from a mesh via `<a4sx> mesh cell revoke <meshID> <cellRef> --yes --wait`.
func (r *ActionRunner) RevokeMeshCell(ctx context.Context, meshID, cellRef string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-cell-revoke", CLISource: r.cliSource()}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if err := validateCellRef(cellRef); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell reference"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.Cell = cellRef

	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), []string{"mesh", "cell", "revoke", meshID, cellRef, "--yes", "--wait"})
	return mayHaveGoneThrough(r.finishTextAction(ctx, res, out, err, t0, fmt.Sprintf("Revoked cell %s", cellRef), TextRevokingCellTimedOut, fmt.Sprintf("Couldn't revoke cell %s", cellRef)))
}

// AttachSessionToMesh converts a running local Antigravity or Claude Code session into a mesh cell in 1 click.
// For Antigravity sessions it invokes:
//
//	a4sx cell attach --harness agy-attach --conversation <sessionID> --mesh <meshID> [--as <cellName>] --json
//
// For Claude Code sessions it invokes:
//
//	a4sx cell attach --mesh <meshID> [--as <cellName>] --target-pid <pid> [--target-session <sessionID>] --json
//
// It uses a 120s timeout (never clamped to 30s) for fresh browser confirmation, scrubs all secrets/tokens/URLs,
// parses `plugin_loaded` and `inbound_host_state`, and returns `NeedsFallback: true` on older CLIs (< 0.59.195)
// that do not recognize `--target-pid`.
// TextCellNameTaken is the exact user-facing heading when a chosen cell name already exists in the mesh.
const (
	TextCellNameTaken          = "You already have a cell with this name"
	TextCellNameTakenDetail    = "You already have a cell with this name. Choose another name."
	TextCouldntCheckCellsRetry = "Couldn't check your cells. Try again."
)

// CellNamesInMeshFromSnapshotChecked returns the deduplicated lowercase cell names known to belong
// to meshID from snap. It fails closed when snap is nil or snap.Errors["cells"] is non-empty.
func CellNamesInMeshFromSnapshotChecked(snap *Snapshot, meshID string) ([]string, error) {
	if snap == nil {
		return nil, errors.New(TextCouldntCheckCellsRetry)
	}
	if snap.Errors != nil && strings.TrimSpace(snap.Errors["cells"]) != "" {
		return nil, errors.New(TextCouldntCheckCellsRetry)
	}
	return CellNamesInMeshFromSnapshot(snap, meshID), nil
}

// CellNamesInMeshFromSnapshot returns the deduplicated lowercase cell names known to belong to meshID
// from Snapshot.Cells, Snapshot.MeshPeers, and Snapshot.Meshes instances.
func CellNamesInMeshFromSnapshot(snap *Snapshot, meshID string) []string {
	mid := strings.TrimSpace(meshID)
	if snap == nil || mid == "" {
		return nil
	}
	seen := map[string]bool{}
	add := func(raw string) {
		n := strings.ToLower(strings.TrimSpace(raw))
		if n != "" {
			seen[n] = true
		}
	}
	if root, ok := snap.Cells.(map[string]any); ok && root != nil {
		if rows, ok := root["cells"].([]any); ok {
			for _, item := range rows {
				m, ok := item.(map[string]any)
				if !ok || m == nil {
					continue
				}
				cmid := strings.TrimSpace(firstString(m, "mesh_id", "mesh"))
				if strings.EqualFold(cmid, mid) {
					add(firstString(m, "name"))
				}
			}
		}
	}
	if snap.MeshPeers != nil {
		var peers []any
		switch v := snap.MeshPeers[mid].(type) {
		case map[string]any:
			if rows, ok := v["peers"].([]any); ok {
				peers = rows
			}
		case []any:
			peers = v
		}
		for _, item := range peers {
			if m, ok := item.(map[string]any); ok && m != nil {
				add(firstString(m, "name"))
			}
		}
	}
	if root, ok := snap.Meshes.(map[string]any); ok && root != nil {
		if meshes, ok := root["meshes"].([]any); ok {
			for _, item := range meshes {
				m, ok := item.(map[string]any)
				if !ok || m == nil {
					continue
				}
				mmid := strings.TrimSpace(firstString(m, "mesh_id", "id"))
				if !strings.EqualFold(mmid, mid) {
					continue
				}
				if insts, ok := m["instances"].([]any); ok {
					for _, inst := range insts {
						if im, ok := inst.(map[string]any); ok && im != nil {
							add(firstString(im, "name"))
						}
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// CellNameExistsInList reports whether cellName matches any entry in existing (case-insensitive exact match).
func CellNameExistsInList(existing []string, cellName string) bool {
	target := strings.ToLower(strings.TrimSpace(cellName))
	if target == "" {
		return false
	}
	for _, n := range existing {
		if strings.ToLower(strings.TrimSpace(n)) == target {
			return true
		}
	}
	return false
}

// NextFreeCellName returns base if it is not taken in existing, otherwise <base>-2, <base>-3, ...
func NextFreeCellName(existing []string, base string) string {
	b := strings.ToLower(strings.TrimSpace(base))
	if b == "" {
		return ""
	}
	if !CellNameExistsInList(existing, b) {
		return b
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", b, i)
		if !CellNameExistsInList(existing, cand) {
			return cand
		}
	}
}

func (r *ActionRunner) checkCellNameTakenInMesh(meshID, cellName string) (bool, error) {
	if r == nil {
		return false, nil
	}
	if r.CellNamesInMeshCheckedFn != nil {
		names, err := r.CellNamesInMeshCheckedFn(meshID)
		if err != nil {
			return false, err
		}
		return CellNameExistsInList(names, cellName), nil
	}
	if r.CellNamesInMeshFn != nil {
		return CellNameExistsInList(r.CellNamesInMeshFn(meshID), cellName), nil
	}
	return false, nil
}

func (r *ActionRunner) AttachSessionToMesh(ctx context.Context, pid, sessionID, harness, meshID, cellName string) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action:    "attach-session",
		CLISource: r.cliSource(),
	}

	if err := ValidateMeshID(meshID); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh ID"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	cellName = strings.TrimSpace(cellName)
	if cellName != "" {
		if err := ValidateCellName(cellName); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid cell name"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
		res.Cell = cellName
		if taken, err := r.checkCellNameTakenInMesh(meshID, cellName); err != nil {
			res.Status = ActionStatusError
			res.Summary = TextCouldntCheckCellsRetry
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		} else if taken {
			res.Status = ActionStatusError
			res.Summary = TextCellNameTaken
			res.Error = TextCellNameTakenDetail
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
		if err := ValidateNewCellName(cellName); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid cell name"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}

	h := strings.TrimSpace(harness)
	var args []string
	isAgy := IsAgyHarness(h)
	pullHarness, isPull := pullAttachCLIHarness(h)
	switch {
	case isAgy:
		if err := ValidateSessionID(sessionID); err != nil {
			res.Status = ActionStatusError
			res.Summary = TextCouldntMakeSessionACell
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
		if r.missingNativeCLIForAttach() {
			return r.cliNeedsNativeAttachResult(res, t0)
		}
		if cliVersionBelow(r.detectCLIVersion(ctx), MinCLIVersionAgyAttach) {
			return cliTooOldAttachResult(res, MinCLIVersionAgyAttach, t0)
		}
		args = []string{"cell", "attach", "--harness", "agy-attach", "--conversation", sessionID, "--mesh", meshID}
		if cellName != "" {
			args = append(args, "--as", cellName)
		}
		args = append(args, "--json")

	case isPull:
		isChatGPTCodex := strings.EqualFold(h, "chatgpt-codex")
		useConv := isChatGPTCodex || (ChatGPTAddChatEnabled() && (IsCodexHarness(pullHarness) || IsChatGPTHarness(pullHarness)) && strings.TrimSpace(sessionID) != "")
		if useConv {
			if err := ValidateSessionID(sessionID); err != nil {
				res.Status = ActionStatusError
				res.Summary = TextCouldntMakeSessionACell
				res.Error = err.Error()
				res.TookMS = time.Since(t0).Milliseconds()
				return res
			}
		}
		if r.missingNativeCLIForAttach() {
			return r.cliNeedsNativeAttachResult(res, t0)
		}
		if cliVersionBelow(r.detectCLIVersion(ctx), MinCLIVersionPullAttach) {
			return cliTooOldAttachResult(res, MinCLIVersionPullAttach, t0)
		}
		args = []string{"cell", "attach", "--harness", pullHarness}
		if useConv {
			args = append(args, "--conversation", sessionID)
		}
		args = append(args, "--mesh", meshID)
		if cellName != "" {
			args = append(args, "--as", cellName)
		}
		args = append(args, "--json")

	case h == "" || (IsClaudeHarness(h) && !strings.EqualFold(h, "claude-desktop")):
		if strings.TrimSpace(pid) == "" && strings.TrimSpace(sessionID) == "" && strings.EqualFold(h, "claude-code") {
			if r.missingNativeCLIForAttach() {
				return r.cliNeedsNativeAttachResult(res, t0)
			}
			args = []string{"cell", "attach", "--harness", "claude-code", "--mesh", meshID}
			if cellName != "" {
				args = append(args, "--as", cellName)
			}
			args = append(args, "--json")
			break
		}
		pidNum, err := ValidateTargetPID(pid)
		if err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid target PID"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
		if sessionID != "" {
			if err := ValidateSessionID(sessionID); err != nil {
				res.Status = ActionStatusError
				res.Summary = TextCouldntMakeSessionACell
				res.Error = err.Error()
				res.TookMS = time.Since(t0).Milliseconds()
				return res
			}
		}
		args = []string{"cell", "attach", "--mesh", meshID}
		if cellName != "" {
			args = append(args, "--as", cellName)
		}
		args = append(args, "--target-pid", strconv.FormatUint(uint64(pidNum), 10))
		if sessionID != "" {
			args = append(args, "--target-session", sessionID)
		}
		args = append(args, "--json")

	default:
		res.Status = ActionStatusUnavailable
		res.NeedsFallback = true
		res.Summary = TextCantAttachThisKindOfSession
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	uiTok := ""
	runCtx := ctx
	if passUITokenToCLI && isPull {
		uiTok = a4cli.NewUIToken()
		runCtx = withUIToken(ctx, uiTok)
	}
	out, err := r.run(runCtx, r.runTimeout(ctx, DefaultAttachSessionTimeout), args)
	res.ExitCode = out.ExitCode
	res.Output = scrubCellPairingSecrets(r.combineSanitized(out.Stdout, out.Stderr))
	res.TookMS = time.Since(t0).Milliseconds()

	rawCombined := string(out.Stdout) + "\n" + string(out.Stderr)
	code := ""
	for _, ln := range strings.Split(rawCombined, "\n") {
		if c := ExtractPairingCode(ln); c != "" {
			code = c
			break
		}
	}

	parsed, jsonErr := decodeSanitizedJSONObject(out.Stdout)
	if parsed != nil {
		res.Data = parsed
		res.PluginLoaded, res.InboundHostState = extractAttachTargetState(parsed)
		if code != "" {
			res.Data["confirmation_code"] = code
		}
		if pretty, mErr := json.MarshalIndent(parsed, "", "  "); mErr == nil {
			res.Output = scrubCellPairingSecrets(SanitizeOutputWithLimit(string(pretty), r.maxOutputBytes()))
		}
	} else if code != "" {
		res.Data = map[string]any{"confirmation_code": code}
	}
	if err == nil && isPull && uiTok != "" {
		maybeRegisterUITokenFromAttach(parsed, uiTok)
	}

	if err != nil {
		if !isAgy && !isPull && isOlderCLITargetFlagError(rawCombined) {
			res.Status = ActionStatusUnavailable
			res.NeedsFallback = true
			res.Summary = TextA4sxTooOldToAttach
			return res
		}
		if isPull && isOlderCLIPullHarnessError(rawCombined) {
			return cliTooOldAttachResult(res, MinCLIVersionPullAttach, t0)
		}
		if isAgy && isOlderCLIPullHarnessError(rawCombined) {
			return cliTooOldAttachResult(res, MinCLIVersionAgyAttach, t0)
		}
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		switch st {
		case ActionStatusTimeout:
			res.Summary = TextCouldntMakeSessionACell
			res.Error = TextMayHaveGoneThroughAnyway + " " + browserConfirmationTimeoutMsg
		case ActionStatusCancelled:
			res.Summary = "Canceled"
			res.Error = ""
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
			res.Error = scrubCellPairingSecrets(errMsg)
		default:
			if msg := extractJSONErrorMessage(parsed); msg != "" {
				errMsg = msg
			} else if jsonErr != nil {
				errMsg = SanitizeOutputWithLimit(jsonErr.Error(), 512)
			} else if first := firstNonEmptyLine(res.Output); first != "" && !isJSONOpeningLine(first) {
				errMsg = first
			}
			res.Error = scrubCellPairingSecrets(errMsg)
			res.Summary = TextCouldntMakeSessionACell
		}
		return res
	}
	if jsonErr != nil {
		res.Status = ActionStatusError
		res.Error = scrubCellPairingSecrets(SanitizeOutputWithLimit(jsonErr.Error(), 512))
		res.Summary = TextCouldntMakeSessionACell
		return res
	}
	if approveRes, handled := r.maybeHandleApproveInBrowser(res, out.Stdout, parsed); handled {
		return approveRes
	}

	res.OK = true
	res.Status = ActionStatusOK
	label := cellName
	if label == "" {
		if c, ok := res.Data["cell"].(string); ok && c != "" {
			label = c
			res.Cell = c
		}
	}
	subject := "Session"
	if label != "" {
		subject = fmt.Sprintf("Cell %s", label)
	}
	switch {
	case res.PluginLoaded != nil && !*res.PluginLoaded:
		res.Summary = fmt.Sprintf(TextAttachedRestartSession, subject)
	case res.InboundHostState == "held_by_host":
		res.Summary = fmt.Sprintf(TextAttachedMessagesHeld, subject)
	case res.InboundHostState == "refused_by_host":
		res.Summary = fmt.Sprintf(TextAttachedMessagesRefused, subject)
	default:
		if label != "" {
			res.Summary = fmt.Sprintf(TextCellAttachedToMesh, label)
		} else {
			res.Summary = TextAttachedSessionToMesh
		}
	}
	return res
}

// mayHaveGoneThrough: after a timeout nobody knows whether the server did it.
func mayHaveGoneThrough(res ActionResult) ActionResult {
	if res.Status == ActionStatusTimeout {
		res.Error = TextMayHaveGoneThroughAnyway
	}
	return res
}

func (r *ActionRunner) finishTextAction(ctx context.Context, res ActionResult, out CommandOutput, err error, t0 time.Time, okSummary, timeoutSummary, errSummary string) ActionResult {
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()
	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		if st == ActionStatusError {
			errMsg = plainCLIErrorLine(res.Output, errSummary)
		}
		res.Error = errMsg
		switch st {
		case ActionStatusTimeout:
			res.Summary = timeoutSummary
		case ActionStatusCancelled:
			res.Summary = "Canceled"
			res.Error = ""
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
		default:
			res.Summary = errSummary
		}
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = okSummary
	return res
}

func (r *ActionRunner) finishJSONAction(ctx context.Context, res ActionResult, out CommandOutput, err error, t0 time.Time, okSummary, timeoutSummary, errSummary string) ActionResult {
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
			errMsg = plainCLIErrorLine(msg, errSummary)
		} else if jsonErr != nil && st == ActionStatusError {
			errMsg = plainCLIErrorLine(jsonErr.Error(), errSummary)
		} else if st == ActionStatusError {
			errMsg = plainCLIErrorLine(res.Output, errSummary)
		}
		res.Error = errMsg
		switch st {
		case ActionStatusTimeout:
			res.Summary = timeoutSummary
		case ActionStatusCancelled:
			res.Summary = "Canceled"
			res.Error = ""
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
		default:
			res.Summary = errSummary
		}
		return res
	}
	if jsonErr != nil {
		res.Status = ActionStatusError
		res.Error = plainCLIErrorLine(jsonErr.Error(), errSummary)
		res.Summary = errSummary
		return res
	}

	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = okSummary
	return res
}
