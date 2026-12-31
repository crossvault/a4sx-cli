package status

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	a4cli "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

const (
	// DefaultActionTimeout bounds interactive CLI actions like stop, attach, and diagnose.
	DefaultActionTimeout = 30 * time.Second
	// DefaultAttachSessionTimeout bounds 1-click session-to-cell conversion waiting for fresh browser approval.
	DefaultAttachSessionTimeout = 120 * time.Second
	// DefaultHostStatusTimeout bounds host-status probes so Settings stays responsive.
	DefaultHostStatusTimeout = 15 * time.Second
	// DefaultUpdateTimeout bounds `a4sx update` network/download work.
	DefaultUpdateTimeout = 90 * time.Second
	// DefaultLoginTimeout bounds browser-based `a4sx login` approval polling.
	DefaultLoginTimeout = 5 * time.Minute
	// UpdateCheckTTL bounds in-memory caching of update availability probes.
	UpdateCheckTTL = 15 * time.Minute
	// DefaultMaxOutputBytes caps sanitized action output returned to the WebView.
	DefaultMaxOutputBytes = 64 * 1024
	// maxCaptureBytes bounds raw subprocess stdout/stderr buffering before sanitization.
	maxCaptureBytes = 256 * 1024
)

// ActionStatus values returned in ActionResult.Status and LoginState.Status.
const (
	ActionStatusIdle             = "idle"
	ActionStatusPending          = "pending"
	ActionStatusOK               = "ok"
	ActionStatusApproveInBrowser = "approve_in_browser"
	ActionStatusError            = "error"
	ActionStatusTimeout          = "timeout"
	ActionStatusCancelled        = "cancelled"
	ActionStatusUnchanged        = "unchanged"
	ActionStatusUnavailable      = "unavailable"
	ActionStatusUpToDate         = "up_to_date"
	ActionStatusNotServed        = "not_served"
	ActionStatusNotSetUp         = "not_set_up"
)

// TextHostStatusNotSetUp is the neutral message shown when no background service is configured or running.
const TextHostStatusNotSetUp = "No background service is set up on this computer. It keeps cells running when this window is closed; your cells work fine without it."

// ErrCLINotFound is returned when neither a native a4sx binary nor amdx.py is configured.
var ErrCLINotFound = errors.New(TextA4sxIsntInstalledOnThisComputer)

// validCellNameRx strictly permits safe cell identifiers (never flags, spaces, or shell/path syntax).
var validCellNameRx = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// validMeshIDRx strictly permits canonical a4sx mesh IDs (msh_<alnum>).
var validMeshIDRx = regexp.MustCompile(`^msh_[A-Za-z0-9]+$`)

// ValidateCellName ensures cellName is safe to pass as a CLI positional/flag argument.
func ValidateCellName(cellName string) error {
	if !isCellName(cellName) {
		return internalErr("invalid cell name: must start with a letter or digit and contain only letters, digits, '.', '_' or '-' (max 64 characters)")
	}
	return nil
}

func isCellName(s string) bool { return validCellNameRx.MatchString(s) && !strings.Contains(s, "..") }

// ValidateMeshID ensures meshID matches the canonical msh_<alnum> format.
func ValidateMeshID(meshID string) error {
	if !validMeshIDRx.MatchString(meshID) {
		return internalErr("invalid mesh ID: must start with msh_ followed by letters and digits only")
	}
	return nil
}

// TextSignOutNotConfirmed: signed out here, but the server didn't confirm it (or wasn't reached).
const TextSignOutNotConfirmed = "Signed out on this computer. The server didn't confirm it, so the sign-in or key may still work elsewhere. End it on the website under Account › Sign-in & security."

// TextRouterTokenStays: `logout --all` removed a router token here; the server still takes it.
const TextRouterTokenStays = "The router token may still be valid. Revoke it on the website under Account › Sign-in & security › Agent keys."

// CommandOutput holds raw output from a single direct CLI invocation.
type CommandOutput struct {
	Stdout    []byte
	Stderr    []byte
	ExitCode  int
	Truncated bool // Stdout is longer than what was read
}

type stdoutLimitKey struct{}

// withStdoutLimit lets one command answer with more than maxCaptureBytes.
func withStdoutLimit(ctx context.Context, n int) context.Context {
	return context.WithValue(ctx, stdoutLimitKey{}, n)
}

func stdoutLimit(ctx context.Context) int {
	if n, ok := ctx.Value(stdoutLimitKey{}).(int); ok {
		return n
	}
	return maxCaptureBytes
}

type cmdStdinKey struct{}

// withStdin attaches non-empty stdin data for a single CLI invocation (e.g. `mesh join -`),
// keeping secrets out of process argv.
func withStdin(ctx context.Context, data string) context.Context {
	return context.WithValue(ctx, cmdStdinKey{}, data)
}

func cmdStdin(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if s, ok := ctx.Value(cmdStdinKey{}).(string); ok {
		return s
	}
	return ""
}

// CommandRunner executes the a4sx CLI directly (never through a shell) with the given context and argv.
type CommandRunner func(ctx context.Context, args []string) (CommandOutput, error)

// StreamCommandRunner executes the a4sx CLI directly (no shell) and invokes onLine for each stdout/stderr line as it arrives.
type StreamCommandRunner func(ctx context.Context, args []string, onLine func(line string)) (CommandOutput, error)

// LoginState describes the current or most recent browser sign-in flow for the desktop UI.
type LoginState struct {
	InProgress  bool   `json:"in_progress"`
	OK          bool   `json:"ok"`
	Status      string `json:"status"`
	Summary     string `json:"summary,omitempty"`
	PairingCode string `json:"pairing_code,omitempty"`
	Output      string `json:"output,omitempty"`
	Error       string `json:"error,omitempty"`
	Unavailable bool   `json:"unavailable,omitempty"`
	TookMS      int64  `json:"took_ms,omitempty"`
}

// ActionResult is the sanitized, WebView-safe result of running a single interactive CLI action.
type ActionResult struct {
	OK               bool           `json:"ok"`
	Action           string         `json:"action"`
	Cell             string         `json:"cell,omitempty"`
	Status           string         `json:"status"`
	Summary          string         `json:"summary"`
	Output           string         `json:"output,omitempty"`
	Error            string         `json:"error,omitempty"`
	Stays            bool           `json:"stays,omitempty"` // the message stays until the person closes it
	Data             map[string]any `json:"data,omitempty"`
	ExitCode         int            `json:"exit_code"`
	TookMS           int64          `json:"took_ms"`
	CLISource        string         `json:"cli_source,omitempty"`
	Unavailable      bool           `json:"unavailable,omitempty"`
	NeedsFallback    bool           `json:"needs_fallback,omitempty"`
	PluginLoaded     *bool          `json:"plugin_loaded,omitempty"`
	InboundHostState string         `json:"inbound_host_state,omitempty"`
}

// ActionRunner executes bounded, secret-redacted interactive CLI actions against a4sx.
type ActionRunner struct {
	CLI                      Amdx
	RunCmd                   CommandRunner                         // optional override for isolated tests; defaults to direct exec of CLI
	CLIVersionFn             func(ctx context.Context) string      // optional override for CLI version detection in tests
	CellNamesInMeshFn        func(meshID string) []string          // optional existing-cell lookup per mesh to refuse taken names before CLI calls
	CellNamesInMeshCheckedFn func(meshID string) ([]string, error) // optional fail-closed existing-cell lookup per mesh
	RunStreamCmd             StreamCommandRunner                   // optional streaming override for isolated login tests
	OpenFolderFn             func(dir string) error
	OpenURLFn                func(rawURL string) error
	ApproveBaseURL           string        // optional configured base origin (defaults to DefaultApproveOrigin)
	ApproveOriginFn          func() string // optional dynamic base origin provider (e.g. from latest Snapshot)
	FocusPIDFunc             func(pid int) error
	FocusWindowFunc          func(pid int, cellName, harness, folder string) error
	A4SXDir                  string // optional override for tests (defaults to A4SX())
	InstallDir               string // optional override for tests (defaults to DefaultInstallDir())
	DefaultTimeout           time.Duration
	HostStatusTimeout        time.Duration
	UpdateTimeout            time.Duration
	LoginTimeout             time.Duration
	MaxOutputBytes           int
}

// NewActionRunner constructs an ActionRunner backed by cli with safe default bounds.
func NewActionRunner(cli Amdx) *ActionRunner {
	return &ActionRunner{
		CLI:               cli,
		DefaultTimeout:    DefaultActionTimeout,
		HostStatusTimeout: DefaultHostStatusTimeout,
		UpdateTimeout:     DefaultUpdateTimeout,
		LoginTimeout:      DefaultLoginTimeout,
		MaxOutputBytes:    DefaultMaxOutputBytes,
	}
}

func (r *ActionRunner) defaultTimeout() time.Duration {
	if r != nil && r.DefaultTimeout > 0 {
		return r.DefaultTimeout
	}
	return DefaultActionTimeout
}

func (r *ActionRunner) hostStatusTimeout() time.Duration {
	if r != nil && r.HostStatusTimeout > 0 {
		return r.HostStatusTimeout
	}
	if r != nil && r.DefaultTimeout > 0 && r.DefaultTimeout < DefaultHostStatusTimeout {
		return r.DefaultTimeout
	}
	return DefaultHostStatusTimeout
}

func (r *ActionRunner) updateTimeout() time.Duration {
	if r != nil && r.UpdateTimeout > 0 {
		return r.UpdateTimeout
	}
	return DefaultUpdateTimeout
}

func (r *ActionRunner) loginTimeout() time.Duration {
	if r != nil && r.LoginTimeout > 0 {
		return r.LoginTimeout
	}
	return DefaultLoginTimeout
}

func (r *ActionRunner) maxOutputBytes() int {
	if r != nil && r.MaxOutputBytes > 0 {
		return r.MaxOutputBytes
	}
	return DefaultMaxOutputBytes
}

func (r *ActionRunner) cliSource() string {
	if r == nil {
		return "none"
	}
	return r.CLI.Source()
}

// limitedBuffer caps captured bytes in memory so a noisy subprocess cannot exhaust RAM.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if b.limit <= 0 {
		return origLen, nil
	}
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		p = p[:rem]
		b.truncated = true
	}
	_, _ = b.buf.Write(p)
	return origLen, nil
}

func (r *ActionRunner) execDirect(ctx context.Context, args []string) (CommandOutput, error) {
	if r == nil {
		return CommandOutput{}, ErrCLINotFound
	}
	return r.execDirectWithCLI(ctx, r.CLI, args)
}

// stripSSHEnv returns a copy of env with SSH_CONNECTION, SSH_CLIENT, and SSH_TTY removed so
// child a4sx CLI invocations spawned by the desktop GUI (including apps launched via
// `open "a4sx Mesh.app"` from an SSH session) still open the local browser rather than
// treating the session as headless SSH.
func stripSSHEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if ok && isStrippedSSHEnvKey(key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func isStrippedSSHEnvKey(key string) bool {
	return strings.EqualFold(key, "SSH_CONNECTION") ||
		strings.EqualFold(key, "SSH_CLIENT") ||
		strings.EqualFold(key, "SSH_TTY")
}

// passUITokenToCLI gates passing A4SX_UI_TOKEN_HANDLE / A4SX_UI_TOKEN_FD to a4sx.exe.
// Kept false for 1.0.7 compatibility so the CLI never receives UI token handles.
const passUITokenToCLI = false

// attachUITokenPipeFn creates and attaches the inherited UI approval token pipe (swapped in tests).
var attachUITokenPipeFn = a4cli.AttachUITokenPipe

func (r *ActionRunner) execDirectWithCLI(ctx context.Context, cli Amdx, args []string) (CommandOutput, error) {
	if !cli.OK() {
		return CommandOutput{}, ErrCLINotFound
	}
	if err := cli.VerifyBeforeRun(); err != nil {
		return CommandOutput{}, err
	}
	var cmd *exec.Cmd
	if cli.IsNative() {
		cmd = exec.CommandContext(ctx, cli.Bin, args...)
	} else {
		argv := make([]string, 0, len(args)+2)
		argv = append(argv, "-I", cli.Script)
		argv = append(argv, args...)
		cmd = exec.CommandContext(ctx, cli.Python, argv...)
	}
	cmd.Env = a4cli.ScrubUITokenEnv(stripSSHEnv(os.Environ()))
	hideConsole(cmd)
	cmd.WaitDelay = 500 * time.Millisecond
	outBuf := &limitedBuffer{limit: stdoutLimit(ctx)}
	errBuf := &limitedBuffer{limit: maxCaptureBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	if stdinData := cmdStdin(ctx); stdinData != "" {
		cmd.Stdin = strings.NewReader(stdinData)
	} else {
		cmd.Stdin = nil
	}
	uiTokCleanup := func() {}
	if passUITokenToCLI {
		if uiTok := cmdUIToken(ctx); uiTok != "" && cli.IsNative() {
			cleanup, perr := attachUITokenPipeFn(cmd, uiTok)
			if perr != nil {
				return CommandOutput{}, fmt.Errorf("attach ui token pipe: %w", perr)
			}
			uiTokCleanup = cleanup
		}
	}

	var err error
	if err = cmd.Start(); err != nil {
		uiTokCleanup()
		return CommandOutput{}, err
	}
	uiTokCleanup() // close parent's copy of the pipe read end right after spawn
	err = cmd.Wait()
	res := CommandOutput{
		Stdout:    outBuf.buf.Bytes(),
		Stderr:    errBuf.buf.Bytes(),
		Truncated: outBuf.truncated,
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		}
	}
	return res, err
}

func (r *ActionRunner) installDir() string {
	if r != nil && strings.TrimSpace(r.InstallDir) != "" {
		return strings.TrimSpace(r.InstallDir)
	}
	d, _ := DefaultInstallDir()
	return d
}

func (r *ActionRunner) a4sxDir() string {
	if r != nil && strings.TrimSpace(r.A4SXDir) != "" {
		return strings.TrimSpace(r.A4SXDir)
	}
	return A4SX()
}

func (r *ActionRunner) hasOrchestratorDir() bool {
	dir := r.a4sxDir()
	if dir == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(dir, "orchestrator"))
	return err == nil && st.IsDir()
}

// resolveHostStatusCLI returns the manifest-verified installed native Go CLI (or verified bundled
// sibling native CLI) for read-only host-status --json when available, falling back to the
// configured CLI runner when no verified native CLI exists.
// When the configured CLI is unset/missing (!r.CLI.OK()), it returns r.CLI directly without escaping
// to host directories.
func (r *ActionRunner) resolveHostStatusCLI() Amdx {
	if r == nil {
		return Amdx{}
	}
	if !r.CLI.OK() || r.CLI.IsNative() {
		return r.CLI
	}
	if verified, ok := ResolveInstalledNativeCLI(r.installDir()); ok {
		return Amdx{Bin: verified}
	}
	if exe, err := install.InitialDesktopExecPath(); err == nil && strings.TrimSpace(exe) != "" {
		appDir := filepath.Dir(filepath.Clean(strings.TrimSpace(exe)))
		if sibCLI, guard, _, _, _, _, ok := resolveBundledSiblingSet(appDir, runtime.GOOS, currentBundledPins()); ok {
			return Amdx{Bin: sibCLI, Origin: CLIOriginBundled, bundled: guard}
		}
	}
	return r.CLI
}

func (r *ActionRunner) run(ctx context.Context, timeout time.Duration, args []string) (CommandOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		out CommandOutput
		err error
	)
	if r != nil && r.RunCmd != nil {
		out, err = r.RunCmd(runCtx, args)
	} else {
		out, err = r.execDirect(runCtx, args)
	}
	if err != nil && runCtx.Err() != nil {
		return out, runCtx.Err()
	}
	return out, err
}

func (r *ActionRunner) execStreamDirect(ctx context.Context, args []string, onLine func(string)) (CommandOutput, error) {
	if r == nil || !r.CLI.OK() {
		return CommandOutput{}, ErrCLINotFound
	}
	if err := r.CLI.VerifyBeforeRun(); err != nil {
		return CommandOutput{}, err
	}
	var cmd *exec.Cmd
	if r.CLI.IsNative() {
		cmd = exec.CommandContext(ctx, r.CLI.Bin, args...)
	} else {
		argv := make([]string, 0, len(args)+2)
		argv = append(argv, "-I", r.CLI.Script)
		argv = append(argv, args...)
		cmd = exec.CommandContext(ctx, r.CLI.Python, argv...)
	}
	cmd.Env = stripSSHEnv(os.Environ())
	hideConsole(cmd)
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Stdin = nil

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return CommandOutput{}, err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return CommandOutput{}, err
	}
	if err := cmd.Start(); err != nil {
		return CommandOutput{}, err
	}

	outBuf := &limitedBuffer{limit: maxCaptureBytes}
	errBuf := &limitedBuffer{limit: maxCaptureBytes}
	var lineMu sync.Mutex
	var wg sync.WaitGroup
	readPipe := func(pipe io.Reader, dst *limitedBuffer) {
		defer wg.Done()
		br := bufio.NewReader(pipe)
		for {
			line, readErr := br.ReadString('\n')
			if len(line) > 0 {
				_, _ = dst.Write([]byte(line))
				if onLine != nil {
					clean := strings.TrimRight(line, "\r\n")
					lineMu.Lock()
					onLine(clean)
					lineMu.Unlock()
				}
			}
			if readErr != nil {
				return
			}
		}
	}
	wg.Add(2)
	go readPipe(stdoutPipe, outBuf)
	go readPipe(stderrPipe, errBuf)
	wg.Wait()

	err = cmd.Wait()
	res := CommandOutput{
		Stdout: outBuf.buf.Bytes(),
		Stderr: errBuf.buf.Bytes(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		}
	}
	return res, err
}

func (r *ActionRunner) runStream(ctx context.Context, timeout time.Duration, args []string, onLine func(string)) (out CommandOutput, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	defer func() { // a program that was stopped only says "exit status 1"
		if err != nil && runCtx.Err() != nil {
			err = runCtx.Err()
		}
	}()

	if r != nil && r.RunStreamCmd != nil {
		return r.RunStreamCmd(runCtx, args, onLine)
	}
	if r != nil && r.RunCmd != nil {
		out, err := r.RunCmd(runCtx, args)
		if onLine != nil {
			for _, raw := range strings.Split(strings.ReplaceAll(string(out.Stdout)+"\n"+string(out.Stderr), "\r\n", "\n"), "\n") {
				if strings.TrimSpace(raw) != "" {
					onLine(raw)
				}
			}
		}
		return out, err
	}
	return r.execStreamDirect(runCtx, args, onLine)
}

func (r *ActionRunner) combineSanitized(stdout, stderr []byte) string {
	out := strings.TrimSpace(string(stdout))
	errOut := strings.TrimSpace(string(stderr))
	var combined string
	switch {
	case out != "" && errOut != "":
		combined = out + "\n" + errOut
	case out != "":
		combined = out
	default:
		combined = errOut
	}
	return SanitizeOutputWithLimit(combined, r.maxOutputBytes())
}

func classifyRunError(ctx context.Context, err error) (status string, unavailable bool, msg string) {
	if errors.Is(err, context.DeadlineExceeded) || (ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)) {
		return ActionStatusTimeout, false, TextTookTooLong
	}
	if errors.Is(err, context.Canceled) || (ctx != nil && errors.Is(ctx.Err(), context.Canceled)) {
		return ActionStatusCancelled, false, "command cancelled"
	}
	if errors.Is(err, ErrCLINotFound) || errors.Is(err, exec.ErrNotFound) {
		return ActionStatusUnavailable, true, ErrCLINotFound.Error()
	}
	if err != nil {
		return ActionStatusError, false, SanitizeOutputWithLimit(err.Error(), 512)
	}
	return ActionStatusOK, false, ""
}

// StopCell stops a running local cell via `<a4sx> mesh cell stop <cellName>`.
func (r *ActionRunner) StopCell(ctx context.Context, cellName string) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action:    "stop",
		CLISource: r.cliSource(),
	}
	if err := ValidateCellName(cellName); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.Cell = cellName

	out, err := r.run(ctx, r.defaultTimeout(), []string{"mesh", "cell", "stop", cellName})
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		if first := firstNonEmptyMeaningfulLine(res.Output); first != "" && st == ActionStatusError {
			errMsg = first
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

// AttachCell starts the connection of a cell that a chat is attached to: `<a4sx> cell attach --as <cellName> --json`. It
// can't open that chat, nor connect a cell without one. meshID "": no other cell has this name.
func (r *ActionRunner) AttachCell(ctx context.Context, cellName, meshID string) ActionResult {
	return r.attachCell(ctx, cellName, meshID, true)
}

func (r *ActionRunner) attachCell(ctx context.Context, cellName, meshID string, openBrowser bool) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action:    "attach",
		CLISource: r.cliSource(),
	}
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

	args := []string{"cell", "attach", "--as", cellName}
	if meshID != "" && meshID != "standalone" {
		args = append(args, "--mesh", meshID)
	}
	args = append(args, "--json")

	uiTok := ""
	runCtx := ctx
	if passUITokenToCLI {
		uiTok = a4cli.NewUIToken()
		runCtx = withUIToken(ctx, uiTok)
	}
	out, err := r.run(runCtx, r.defaultTimeout(), args)
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	// Try to parse structured JSON even if exit code was non-zero (CLI may emit structured error envelope).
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
			errMsg = plainCLIErrorLine(msg, fmt.Sprintf("Couldn't start cell %s", cellName))
		} else if jsonErr != nil && st == ActionStatusError {
			errMsg = plainCLIErrorLine(jsonErr.Error(), fmt.Sprintf("Couldn't start cell %s", cellName))
		} else if st == ActionStatusError {
			errMsg = plainCLIErrorLine(res.Output, fmt.Sprintf("Couldn't start cell %s", cellName))
		}
		res.Error = errMsg
		switch st {
		case ActionStatusTimeout:
			res.Summary, res.Error = fmt.Sprintf(TextStartingCellTimedOut, cellName), TextMayHaveGoneThroughAnyway
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
		default:
			res.Summary = fmt.Sprintf("Couldn't start cell %s", cellName)
		}
		return res
	}
	if jsonErr != nil {
		res.Status = ActionStatusError
		res.Error = plainCLIErrorLine(jsonErr.Error(), fmt.Sprintf("Couldn't start cell %s", cellName))
		res.Summary = fmt.Sprintf("Couldn't start cell %s", cellName)
		return res
	}
	if approveRes, handled := r.maybeHandleApproveInBrowserWithOpen(res, out.Stdout, parsed, openBrowser); handled {
		return approveRes
	}

	if uiTok != "" {
		maybeRegisterUITokenFromAttach(parsed, uiTok)
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = fmt.Sprintf("Cell %s is running", cellName)
	return res
}

// AttachToMesh attaches or creates a cell in meshID via `<a4sx> cell attach --mesh <meshID> [--as <cellName>] --json`.
// Any secrets, tokens, or URL fragments are scrubbed while preserving safe human claim/confirmation codes.
func (r *ActionRunner) AttachToMesh(ctx context.Context, meshID, cellName string) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action:    "attach-mesh",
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
	}

	args := []string{"cell", "attach", "--mesh", meshID}
	if cellName != "" {
		args = append(args, "--as", cellName)
	}
	args = append(args, "--json")

	out, err := r.run(ctx, r.defaultTimeout(), args)
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	code := ""
	for _, ln := range strings.Split(string(out.Stdout)+"\n"+string(out.Stderr), "\n") {
		if c := ExtractPairingCode(ln); c != "" {
			code = c
			break
		}
	}

	parsed, jsonErr := decodeSanitizedJSONObject(out.Stdout)
	if parsed != nil {
		res.Data = parsed
		if code != "" {
			res.Data["confirmation_code"] = code
		}
		if pretty, mErr := json.MarshalIndent(parsed, "", "  "); mErr == nil {
			res.Output = SanitizeOutputWithLimit(string(pretty), r.maxOutputBytes())
		}
	} else if code != "" {
		res.Data = map[string]any{"confirmation_code": code}
	}

	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		switch st {
		case ActionStatusTimeout:
			res.Summary = TextCouldntAttachToMesh
			res.Error = TextMayHaveGoneThroughAnyway
		case ActionStatusCancelled:
			res.Summary = "Canceled"
			res.Error = ""
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
			res.Error = errMsg
		default:
			if msg := extractJSONErrorMessage(parsed); msg != "" {
				errMsg = plainCLIErrorLine(msg, TextCouldntAttachToMesh)
			} else if jsonErr != nil {
				errMsg = plainCLIErrorLine(jsonErr.Error(), TextCouldntAttachToMesh)
			} else {
				errMsg = plainCLIErrorLine(res.Output, TextCouldntAttachToMesh)
			}
			res.Error = errMsg
			res.Summary = TextCouldntAttachToMesh
		}
		return res
	}
	if jsonErr != nil {
		res.Status = ActionStatusError
		res.Error = plainCLIErrorLine(jsonErr.Error(), TextCouldntAttachToMesh)
		res.Summary = TextCouldntAttachToMesh
		return res
	}
	if approveRes, handled := r.maybeHandleApproveInBrowser(res, out.Stdout, parsed); handled {
		return approveRes
	}

	res.OK = true
	res.Status = ActionStatusOK
	if cellName != "" {
		res.Summary = fmt.Sprintf(TextCellAttachedToMesh, cellName)
	} else if c, ok := res.Data["cell"].(string); ok && c != "" {
		res.Cell = c
		res.Summary = fmt.Sprintf(TextCellAttachedToMesh, c)
	} else {
		res.Summary = "Attached to mesh"
	}
	return res
}

// ValidateExistingFolder ensures dirPath is an absolute, clean path to an existing local directory.
func ValidateExistingFolder(dirPath string) (string, error) {
	trimmed := strings.TrimSpace(dirPath)
	if trimmed == "" || strings.ContainsAny(trimmed, "\x00\r\n\t") {
		return "", errors.New("invalid folder path")
	}
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "file://") || strings.HasPrefix(trimmed, "-") {
		return "", errors.New("invalid folder path")
	}
	clean := filepath.Clean(trimmed)
	if !filepath.IsAbs(clean) {
		return "", internalErr("folder path must be absolute")
	}
	st, err := os.Stat(clean)
	if err != nil || !st.IsDir() {
		return "", errors.New(TextFolderDoesNotExist)
	}
	return clean, nil
}

// OpenFolder opens an existing local directory in the OS file manager (Explorer/Finder/xdg-open), never via a shell.
func (r *ActionRunner) OpenFolder(dirPath string) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action: "open-folder",
	}
	clean, err := ValidateExistingFolder(dirPath)
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't open folder"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	openFn := openFolderOS
	if r != nil && r.OpenFolderFn != nil {
		openFn = r.OpenFolderFn
	}
	if err := openFn(clean); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't open folder"
		res.Error = SanitizeOutputWithLimit(err.Error(), 256)
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = "Opened folder"
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}

func openFolderOS(dir string) error {
	install.BlockRealInTests("file manager")
	exe, args, err := buildOpenFolderCommand(runtime.GOOS, dir)
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, args...)
	if runtime.GOOS == "linux" && install.AppImagePath() != "" {
		cmd.Env = sanitizeAppImageEnv(os.Environ())
	}
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// OpenCellStateFolder opens <a4sxDir>/agents/<cellName>/state (proxy.log folder) after validating cellName.
func (r *ActionRunner) OpenCellStateFolder(cellName string) ActionResult {
	t0 := time.Now()
	if err := ValidateCellName(cellName); err != nil {
		return ActionResult{
			OK:      false,
			Action:  "open-folder",
			Status:  ActionStatusError,
			Summary: "Invalid cell name",
			Error:   err.Error(),
			TookMS:  time.Since(t0).Milliseconds(),
		}
	}
	base := A4SX()
	if r != nil && strings.TrimSpace(r.A4SXDir) != "" {
		base = r.A4SXDir
	}
	return r.OpenFolder(filepath.Join(base, "agents", cellName, "state"))
}

// ValidateHTTPSURL strictly permits only https:// URLs with a valid host and no embedded credentials or control chars.
func ValidateHTTPSURL(raw string) (string, error) {
	clean, ok := cleanHTTPSURL(raw)
	if !ok {
		return "", internalErr("only https:// URLs are permitted")
	}
	return clean, nil
}

func cleanHTTPSURL(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n\x00\\") || hasControlRune(trimmed) {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return "", false
	}
	return u.String(), true
}

const (
	// DefaultApproveOrigin is the pinned canonical origin for browser approval URLs when no
	// valid session-exchange.com base origin is explicitly configured.
	DefaultApproveOrigin = "https://session-exchange.com"
)

var (
	validApproveHostRx     = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*session-exchange\.com$`)
	validApproveUserCodeRx = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`)
)

// ConfiguredApproveOrigin mirrors JS configuredApproveOrigin(): it accepts only a clean https://
// origin on session-exchange.com (or a valid subdomain thereof) with no credentials or explicit
// port, and fails closed to DefaultApproveOrigin (https://session-exchange.com) otherwise.
func ConfiguredApproveOrigin(baseURL string) string {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed == "" || strings.Contains(trimmed, "\\") || hasControlRune(trimmed) {
		return DefaultApproveOrigin
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Port() != "" {
		return DefaultApproveOrigin
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if !validApproveHostRx.MatchString(host) {
		return DefaultApproveOrigin
	}
	return "https://" + host
}

// SnapshotWebBaseURL derives the configured web base URL from a Snapshot in the same precedence
// order as JS webBaseURL(), falling back to DefaultApproveOrigin.
func SnapshotWebBaseURL(s *Snapshot) string {
	if s == nil {
		return DefaultApproveOrigin
	}
	if cellsMap, ok := s.Cells.(map[string]any); ok {
		if list, ok := cellsMap["cells"].([]any); ok {
			for _, item := range list {
				cm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				pol, ok := cm["policy"].(map[string]any)
				if !ok {
					continue
				}
				if raw, _ := pol["url"].(string); strings.HasPrefix(strings.TrimSpace(raw), "https://") {
					return ConfiguredApproveOrigin(raw)
				}
			}
		}
	}
	if me, ok := s.Me.(map[string]any); ok {
		for _, k := range []string{"web_url", "console_url", "server_url"} {
			if raw, _ := me[k].(string); strings.HasPrefix(strings.TrimSpace(raw), "https://") {
				return ConfiguredApproveOrigin(raw)
			}
		}
	}
	return DefaultApproveOrigin
}

func (r *ActionRunner) approveBaseURL() string {
	if r != nil {
		if b := strings.TrimSpace(r.ApproveBaseURL); b != "" {
			return b
		}
		if r.ApproveOriginFn != nil {
			if b := strings.TrimSpace(r.ApproveOriginFn()); b != "" {
				return b
			}
		}
	}
	return DefaultApproveOrigin
}

// ValidateApproveInBrowserURL strictly permits only https:// URLs on the pinned default origin
// (https://session-exchange.com) with exact path /meshes/claim and no embedded credentials,
// non-default port, query parameters, backslashes, or control characters.
func ValidateApproveInBrowserURL(raw string) (string, error) {
	return ValidateApproveInBrowserURLForOrigin(raw, DefaultApproveOrigin)
}

// MatchingLoopbackApproveOrigin returns the normalized origin (scheme://host[:port]) when baseURL
// is an explicitly configured loopback URL (127.0.0.1, localhost, or ::1). Non-loopback or
// malformed URLs return ("", false) so callers fall back to pinned https:// origin validation.
func MatchingLoopbackApproveOrigin(baseURL string) (string, bool) {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n\x00\\") || hasControlRune(trimmed) {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.User != nil {
		return "", false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return "", false
	}
	if port := u.Port(); port != "" {
		return u.Scheme + "://" + net.JoinHostPort(host, port), true
	}
	if host == "::1" {
		return u.Scheme + "://[::1]", true
	}
	return u.Scheme + "://" + host, true
}

// ValidateApproveInBrowserURLForOrigin strictly permits only https:// URLs matching the exact
// configured base origin (failing closed to https://session-exchange.com via ConfiguredApproveOrigin)
// — or, when configuredBaseURL is explicitly a loopback origin (127.0.0.1, localhost, or ::1),
// the exact matching loopback origin — with exact path /meshes/claim and no embedded credentials,
// unexpected port, query parameters, backslashes, or control characters.
func ValidateApproveInBrowserURLForOrigin(raw, configuredBaseURL string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.Contains(trimmed, "\\") || hasControlRune(trimmed) {
		return "", internalErr("untrusted browser approval URL")
	}
	if wantLoopback, ok := MatchingLoopbackApproveOrigin(configuredBaseURL); ok {
		if strings.ContainsAny(trimmed, " \t\r\n\x00\\") {
			return "", internalErr("untrusted browser approval URL")
		}
		u, err := url.Parse(trimmed)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.User != nil {
			return "", internalErr("untrusted browser approval URL: invalid loopback approval URL")
		}
		gotLoopback, ok := MatchingLoopbackApproveOrigin(trimmed)
		if !ok || gotLoopback != wantLoopback {
			return "", internalErr("untrusted browser approval URL: not the configured loopback origin")
		}
		if u.Path != "/meshes/claim" || u.RawPath != "" {
			return "", internalErr("untrusted browser approval URL: path must be /meshes/claim")
		}
		if u.RawQuery != "" {
			return "", internalErr("untrusted browser approval URL: unexpected query parameters")
		}
		return u.String(), nil
	}
	wantOrigin := ConfiguredApproveOrigin(configuredBaseURL)
	clean, ok := cleanHTTPSURL(trimmed)
	if !ok {
		return "", internalErr("untrusted browser approval URL: only https:// URLs on the configured origin are permitted")
	}
	u, err := url.Parse(clean)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Port() != "" {
		return "", internalErr("untrusted browser approval URL: only https:// URLs on the configured origin are permitted")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if !validApproveHostRx.MatchString(host) || "https://"+host != wantOrigin {
		return "", internalErr("untrusted browser approval URL: not the configured origin")
	}
	if u.Path != "/meshes/claim" || u.RawPath != "" {
		return "", internalErr("untrusted browser approval URL: path must be /meshes/claim")
	}
	if u.RawQuery != "" {
		return "", internalErr("untrusted browser approval URL: unexpected query parameters")
	}
	return u.String(), nil
}

// ValidateApproveUserCode strictly validates an 8-character human approval code (XXXX-XXXX).
func ValidateApproveUserCode(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if !validApproveUserCodeRx.MatchString(trimmed) {
		return "", internalErr("invalid browser approval user code")
	}
	return trimmed, nil
}

type rawApproveInBrowserPayload struct {
	State           string `json:"state"`
	VerificationURL string `json:"verification_url"`
	UserCode        string `json:"user_code"`
}

func (r *ActionRunner) maybeHandleApproveInBrowser(res ActionResult, rawStdout []byte, parsed map[string]any) (ActionResult, bool) {
	return r.maybeHandleApproveInBrowserWithOpen(res, rawStdout, parsed, true)
}

func (r *ActionRunner) maybeHandleApproveInBrowserWithOpen(res ActionResult, rawStdout []byte, parsed map[string]any, openBrowser bool) (ActionResult, bool) {
	if parsed == nil {
		return res, false
	}
	state, _ := parsed["state"].(string)
	if strings.TrimSpace(state) != ActionStatusApproveInBrowser {
		return res, false
	}

	failClosed := func(summary, errMsg string) (ActionResult, bool) {
		delete(res.Data, "verification_url")
		delete(res.Data, "user_code")
		delete(res.Data, "confirmation_code")
		res.OK = false
		res.Status = ActionStatusError
		res.Summary = summary
		res.Error = errMsg
		return res, true
	}

	var raw rawApproveInBrowserPayload
	if err := json.Unmarshal(bytes.TrimSpace(rawStdout), &raw); err != nil {
		return failClosed(TextBrowserApprovalInvalidDetails, InternalError("invalid approve_in_browser response payload"))
	}

	verificationURL, err := ValidateApproveInBrowserURLForOrigin(raw.VerificationURL, r.approveBaseURL())
	if err != nil {
		return failClosed(TextBrowserApprovalInvalidDetails, err.Error())
	}

	userCode, err := ValidateApproveUserCode(raw.UserCode)
	if err != nil {
		return failClosed(TextBrowserApprovalInvalidDetails, err.Error())
	}

	if res.Data == nil {
		res.Data = map[string]any{}
	}
	// Preserve strictly validated verification_url and user_code in res.Data while keeping res.Output scrubbed.
	res.Data["verification_url"] = verificationURL
	res.Data["user_code"] = userCode

	if openBrowser {
		if openRes := r.OpenURL(verificationURL); !openRes.OK {
			res.Data["browser_open_error"] = openRes.Error
		}
	}

	res.OK = true
	res.Status = ActionStatusApproveInBrowser
	res.Summary = TextApproveInYourBrowserToFinish
	return res, true
}

// OpenURL opens a strictly validated https:// URL in the default browser (never via a shell).
func (r *ActionRunner) OpenURL(rawURL string) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action: "open-url",
	}
	clean, err := ValidateHTTPSURL(rawURL)
	if err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't open link"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	openFn := openURLOS
	if r != nil && r.OpenURLFn != nil {
		openFn = r.OpenURLFn
	}
	if err := openFn(clean); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Couldn't open link"
		res.Error = SanitizeOutputWithLimit(err.Error(), 256)
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = "Opened in browser"
	res.TookMS = time.Since(t0).Milliseconds()
	return res
}

func openURLOS(u string) error {
	install.BlockRealInTests("browser")
	exe, args, err := buildOpenURLCommand(runtime.GOOS, u)
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, args...)
	if runtime.GOOS == "linux" && install.AppImagePath() != "" {
		cmd.Env = sanitizeAppImageEnv(os.Environ())
	}
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// sanitizeAppImageEnv strips AppImage runtime variables from an environment slice
// before launching external Linux desktop apps (browsers, file managers, terminals)
// so child processes do not inherit the AppImage's identity or mount metadata.
func sanitizeAppImageEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "APPIMAGE", "APPDIR", "ARGV0", "OWD", "APPIMAGE_EXTRACT_AND_RUN":
			continue
		}
		out = append(out, kv)
	}
	return out
}

// DiagnoseCell runs read-only diagnostics via `<a4sx> cell diagnose --cell <cellName>`.
func (r *ActionRunner) DiagnoseCell(ctx context.Context, cellName string) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action:    "diagnose",
		CLISource: r.cliSource(),
	}
	if err := ValidateCellName(cellName); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid cell name"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	res.Cell = cellName

	out, err := r.run(ctx, r.defaultTimeout(), []string{"cell", "diagnose", "--cell", cellName})
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		if first := firstNonEmptyMeaningfulLine(res.Output); first != "" && st == ActionStatusError {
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

	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = fmt.Sprintf("Diagnostics completed for %s", cellName)
	return res
}

// HostStatus queries `<a4sx> host-status --json` (preferring an installed, manifest-verified native Go CLI
// when available, falling back to the configured CLI runner) and reports unavailable gracefully on older CLIs.
func (r *ActionRunner) HostStatus(ctx context.Context) ActionResult {
	t0 := time.Now()
	hostCLI := r.resolveHostStatusCLI()
	res := ActionResult{
		Action:    "host-status",
		CLISource: hostCLI.Source(),
	}
	if r != nil && r.RunCmd != nil {
		res.CLISource = r.cliSource()
	}

	// Only short-circuit before running the CLI when A4SXDir is explicitly configured by the caller
	// (tests and explicit local-state checks) and the orchestrator folder is absent.
	if r != nil && strings.TrimSpace(r.A4SXDir) != "" && (hostCLI.OK() || r.RunCmd != nil) && !r.hasOrchestratorDir() {
		res.Status = ActionStatusNotSetUp
		res.Unavailable = false
		res.Summary = TextHostStatusNotSetUp
		res.Error = ""
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	var (
		out CommandOutput
		err error
	)
	if r != nil && r.RunCmd != nil {
		out, err = r.run(ctx, r.hostStatusTimeout(), []string{"host-status", "--json"})
	} else {
		if ctx == nil {
			ctx = context.Background()
		}
		runCtx, cancel := context.WithTimeout(ctx, r.hostStatusTimeout())
		defer cancel()
		out, err = r.execDirectWithCLI(runCtx, hostCLI, []string{"host-status", "--json"})
		if err != nil && runCtx.Err() != nil {
			err = runCtx.Err()
		}
	}
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	rawCombined := strings.ToLower(string(out.Stdout) + "\n" + string(out.Stderr))
	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		if unavail {
			res.Status = ActionStatusUnavailable
			res.Unavailable = true
			res.Summary = TextA4sxNotFound
			res.Error = errMsg
			return res
		}
		if st == ActionStatusTimeout || st == ActionStatusCancelled {
			res.Status = st
			res.Error = errMsg
			res.Summary = TextCouldntReadHostStatus
			return res
		}
		if isHostStatusNotSetUpText(rawCombined) {
			res.Status = ActionStatusNotSetUp
			res.Unavailable = false
			res.Summary = TextHostStatusNotSetUp
			res.Error = ""
			return res
		}
		if isHostStatusUnavailableText(rawCombined) {
			res.Status = ActionStatusUnavailable
			res.Unavailable = true
			res.Summary = TextHostStatusNeedsUpdate
			res.Error = plainCLIErrorLine(res.Output, "")
			return res
		}
		res.Status = ActionStatusError
		res.Error = plainCLIErrorLine(res.Output, TextCouldntReadHostStatus)
		res.Summary = TextCouldntReadHostStatus
		return res
	}

	parsed, jsonErr := decodeSanitizedJSONObject(out.Stdout)
	if jsonErr != nil {
		errText := SanitizeOutputWithLimit(jsonErr.Error(), 512)
		if isHostStatusNotSetUpText(strings.ToLower(errText) + "\n" + rawCombined) {
			res.Status = ActionStatusNotSetUp
			res.Unavailable = false
			res.Summary = TextHostStatusNotSetUp
			res.Error = ""
			return res
		}
		if isHostStatusUnavailableText(strings.ToLower(errText) + "\n" + rawCombined) {
			res.Status = ActionStatusUnavailable
			res.Unavailable = true
			res.Summary = TextHostStatusNeedsUpdate
			res.Error = plainCLIErrorLine(errText, "")
			return res
		}
		res.Status = ActionStatusError
		res.Error = plainCLIErrorLine(errText, TextCouldntReadHostStatus)
		res.Summary = TextCouldntReadHostStatus
		return res
	}
	if parsed == nil {
		res.Status = ActionStatusUnavailable
		res.Unavailable = true
		res.Summary = TextHostStatusNeedsUpdate
		return res
	}

	res.OK = true
	res.Status = ActionStatusOK
	res.Data = parsed
	if pretty, mErr := json.MarshalIndent(parsed, "", "  "); mErr == nil {
		res.Output = SanitizeOutputWithLimit(string(pretty), r.maxOutputBytes())
	}
	res.Summary = summarizeHostStatus(parsed)
	return res
}

// RunUpdate runs `<a4sx> update` and gracefully handles ErrPlatformNotServed and already up-to-date responses.
func (r *ActionRunner) RunUpdate(ctx context.Context) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action:    "update",
		CLISource: r.cliSource(),
	}

	out, err := r.run(ctx, r.updateTimeout(), []string{"update"})
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	rawLower := strings.ToLower(string(out.Stdout) + "\n" + string(out.Stderr))
	if err != nil {
		rawLower += "\n" + strings.ToLower(err.Error())
	}

	if isPlatformNotServedText(rawLower) {
		res.OK = true
		res.Status = ActionStatusNotServed
		res.Unavailable = true
		res.Summary = TextAutomaticUpdatesAreNotServedFor
		return res
	}

	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		if unavail {
			res.Status = ActionStatusUnavailable
			res.Unavailable = true
			res.Summary = TextA4sxNotFound
			res.Error = errMsg
			return res
		}
		if st == ActionStatusTimeout || st == ActionStatusCancelled {
			res.Status = st
			res.Error = errMsg
			res.Summary = TextUpdateCheckTimedOut
			return res
		}
		if isSubcommandUnavailableText(rawLower) {
			res.Status = ActionStatusUnavailable
			res.Unavailable = true
			res.Summary = TextSelfUpdateIsUnavailableOnThis
			res.Error = plainCLIErrorLine(res.Output, "")
			return res
		}
		res.Status = ActionStatusError
		res.Error = plainCLIErrorLine(res.Output, "Update check failed.")
		res.Summary = "Update check failed"
		return res
	}

	res.OK = true
	if isAlreadyUpToDateText(rawLower) {
		res.Status = ActionStatusUpToDate
		res.Summary = TextAlreadyUpToDate
		return res
	}
	res.Status = ActionStatusOK
	if first := firstNonEmptyLine(res.Output); first != "" && len(first) <= 120 {
		res.Summary = first
	} else {
		res.Summary = "Update completed"
	}
	return res
}

// ProcessAlive reports whether pid is currently running on this computer.
func ProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	return procAliveFn(pid, "")
}

// DefaultDownloadPageURL is the canonical a4sx download page shown when self-update is unavailable.
const DefaultDownloadPageURL = "https://session-exchange.com"

// UpdateState describes running versions, update availability, and whether self-update is supported
// (cached in memory for 15 minutes).
type UpdateState struct {
	Available           bool   `json:"available"`
	AppVersion          string `json:"app_version,omitempty"`
	CLIVersion          string `json:"cli_version,omitempty"`
	CLIOrigin           string `json:"cli_origin,omitempty"`
	CLIPath             string `json:"cli_path,omitempty"`
	CLISiblingWarning   string `json:"cli_sibling_warning,omitempty"`
	CLISiblingWarnURL   string `json:"cli_sibling_warning_url,omitempty"`
	CLISiblingNote      string `json:"cli_sibling_note,omitempty"`
	CurrentVersion      string `json:"current_version,omitempty"`
	LatestVersion       string `json:"latest_version,omitempty"`
	WhatsNew            string `json:"whats_new,omitempty"`
	SelfUpdateSupported bool   `json:"self_update_supported"`
	SelfUpdateReason    string `json:"self_update_reason,omitempty"`
	DownloadURL         string `json:"download_url,omitempty"`
	CheckedAt           string `json:"checked_at,omitempty"`
	Error               string `json:"error,omitempty"`
	FailedCheck         bool   `json:"failed_check,omitempty"` // Error is about a failed check: no download page
	TestBuild           bool   `json:"test_build,omitempty"`
}

func applyCLIResolutionToUpdateState(st *UpdateState, cli Amdx) {
	if st == nil {
		return
	}
	res := cli.ResolutionInfo()
	st.CLIOrigin = res.Source
	st.CLIPath = res.Path
	st.CLISiblingWarning = res.Warning
	st.CLISiblingWarnURL = res.WarningURL
	st.CLISiblingNote = res.Note
}

var (
	semverRx        = regexp.MustCompile(`\bv?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\b`)
	serverVersionRx = regexp.MustCompile(`(?i)\bserver\s*:?\s*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)\b`)
)

func safeDownloadURL(raw string) string {
	clean, err := ValidateHTTPSURL(raw)
	if err != nil {
		return DefaultDownloadPageURL
	}
	u, err := url.Parse(clean)
	if err != nil || u.Port() != "" {
		return DefaultDownloadPageURL
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if !validApproveHostRx.MatchString(host) {
		return DefaultDownloadPageURL
	}
	return clean
}

func isSelfUpdateRefusedText(lower string) bool {
	if isPlatformNotServedText(lower) || isSubcommandUnavailableText(lower) {
		return true
	}
	for _, needle := range []string{
		"self-update is unavailable",
		"self_update_unavailable",
		"self-update unavailable",
		"update refused",
		"unknown flag",
		"flag provided but not defined",
		"unrecognized arguments",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// compareSemverCore compares the numeric X.Y.Z portion of two semver strings (-1, 0, +1).
func compareSemverCore(a, b string) int {
	pa := parseSemverCore(a)
	pb := parseSemverCore(b)
	if pa == nil || pb == nil {
		return 0
	}
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func parseSemverCore(s string) []int {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		s = s[:dash]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, p := range parts {
		if len(p) == 0 {
			return nil
		}
		n := 0
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return nil
			}
			n = n*10 + int(p[j]-'0')
		}
		out[i] = n
	}
	return out
}

// ProbeCLIVersion runs `<a4sx> --version` with a short timeout and returns the extracted
// SemVer string (or "" if unavailable).
func (r *ActionRunner) ProbeCLIVersion(ctx context.Context) string {
	if r == nil {
		return ""
	}
	verOut, err := r.run(ctx, 10*time.Second, []string{"--version"})
	if err != nil {
		return ""
	}
	verText := SanitizeOutputWithLimit(string(verOut.Stdout), 256)
	if m := semverRx.FindStringSubmatch(verText); m != nil {
		return m[1]
	}
	return ""
}

// CheckUpdate probes `<a4sx> --version` and `<a4sx> update --check` safely. It reports running CLI version,
// whether an update is available, and whether self-update is supported vs refused/unavailable (W5).
func (r *ActionRunner) CheckUpdate(ctx context.Context) UpdateState {
	st := UpdateState{
		DownloadURL: DefaultDownloadPageURL,
		CheckedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	if r != nil {
		applyCLIResolutionToUpdateState(&st, r.CLI)
	}
	serverVer := ""
	if verOut, err := r.run(ctx, 10*time.Second, []string{"--version"}); err == nil {
		verText := SanitizeOutputWithLimit(string(verOut.Stdout), 256)
		if m := semverRx.FindStringSubmatch(verText); m != nil {
			st.CLIVersion = m[1]
			st.CurrentVersion = m[1]
		}
		if sm := serverVersionRx.FindStringSubmatch(verText); sm != nil {
			serverVer = sm[1]
		}
	}

	out, err := r.run(ctx, r.hostStatusTimeout(), []string{"update", "--check"})
	combined := r.combineSanitized(out.Stdout, out.Stderr)
	low := strings.ToLower(combined)

	if err != nil && combined == "" {
		return st
	}

	// Structured JSON output support (e.g. {"available":true,"current_version":"0.860.0","latest_version":"0.861.0"}).
	if parsed, jsonErr := decodeSanitizedJSONObject(out.Stdout); jsonErr == nil && len(parsed) > 0 {
		if cur := firstStringField(parsed, "current_version", "current"); cur != "" {
			cur = strings.TrimPrefix(cur, "v")
			st.CurrentVersion = cur
			if st.CLIVersion == "" {
				st.CLIVersion = cur
			}
		}
		if latest := firstStringField(parsed, "latest_version", "latest", "available_version", "version"); latest != "" {
			st.LatestVersion = strings.TrimPrefix(latest, "v")
		}
		if dl := firstStringField(parsed, "download_url"); dl != "" {
			st.DownloadURL = safeDownloadURL(dl)
		}
		st.SelfUpdateSupported = true
		if sup, ok := parsed["self_update_supported"].(bool); ok {
			st.SelfUpdateSupported = sup
		}
		if refused, ok := parsed["self_update_refused"].(bool); ok && refused {
			st.SelfUpdateSupported = false
		}
		if statusField := strings.ToLower(firstStringField(parsed, "status", "code", "reason")); statusField == "not_served" || statusField == "platform_not_served" || statusField == "unavailable" || statusField == "refused" || isSelfUpdateRefusedText(statusField) {
			st.SelfUpdateSupported = false
		}
		if !st.SelfUpdateSupported {
			st.SelfUpdateReason = "Self-update is unavailable"
		}
		if avail, ok := parsed["available"].(bool); ok {
			st.Available = avail
			return st
		}
		if avail, ok := parsed["update_available"].(bool); ok {
			st.Available = avail
			return st
		}
		if st.LatestVersion != "" && st.CurrentVersion != "" && st.LatestVersion != st.CurrentVersion {
			if parseSemverCore(st.LatestVersion) != nil && parseSemverCore(st.CurrentVersion) != nil {
				st.Available = compareSemverCore(st.LatestVersion, st.CurrentVersion) > 0
			} else {
				st.Available = true
			}
		}
		return st
	}

	if isSelfUpdateRefusedText(low) {
		st.SelfUpdateSupported = false
		st.SelfUpdateReason = "Self-update is unavailable"
		vers := semverRx.FindAllStringSubmatch(combined, -1)
		if len(vers) >= 2 {
			if st.CurrentVersion == "" {
				st.CurrentVersion = vers[0][1]
			}
			latest := vers[len(vers)-1][1]
			if latest != "" && latest != st.CurrentVersion {
				st.LatestVersion = latest
				st.Available = true
				return st
			}
		} else if len(vers) == 1 && (strings.Contains(low, "available") || strings.Contains(low, "newer") || strings.Contains(low, "update to")) {
			latest := vers[0][1]
			if latest != "" && latest != st.CurrentVersion {
				st.LatestVersion = latest
				st.Available = true
				return st
			}
		}
		if serverVer != "" && st.CurrentVersion != "" && compareSemverCore(serverVer, st.CurrentVersion) > 0 {
			st.LatestVersion = serverVer
			st.Available = true
		}
		return st
	}

	if isAlreadyUpToDateText(low) {
		st.SelfUpdateSupported = true
		return st
	}
	if err != nil {
		return st
	}

	st.SelfUpdateSupported = true
	vers := semverRx.FindAllStringSubmatch(combined, -1)
	if len(vers) >= 2 {
		if st.CurrentVersion == "" {
			st.CurrentVersion = vers[0][1]
		}
		latest := vers[len(vers)-1][1]
		if latest != "" && latest != st.CurrentVersion {
			st.LatestVersion = latest
			st.Available = true
			return st
		}
	}
	if len(vers) == 1 && (strings.Contains(low, "available") || strings.Contains(low, "newer") || strings.Contains(low, "update to")) {
		latest := vers[0][1]
		if latest != "" && latest != st.CurrentVersion {
			st.LatestVersion = latest
			st.Available = true
		}
	}
	return st
}

// UpdateChecker caches desktop/CLI update check results in memory for 15 minutes to avoid frequent server probes.
type UpdateChecker struct {
	Runner  *ActionRunner
	Desktop *DesktopUpdater
	TTL     time.Duration
	Now     func() time.Time

	mu       sync.Mutex
	hasCache bool
	cachedAt time.Time
	cached   UpdateState
}

// NewUpdateChecker creates an in-memory 15-minute TTL UpdateChecker backed by runner.
func NewUpdateChecker(runner *ActionRunner) *UpdateChecker {
	return &UpdateChecker{
		Runner: runner,
		TTL:    UpdateCheckTTL,
	}
}

// NewDesktopUpdateChecker creates an in-memory 15-minute TTL UpdateChecker backed by desktop.
func NewDesktopUpdateChecker(desktop *DesktopUpdater) *UpdateChecker {
	var runner *ActionRunner
	if desktop != nil {
		runner = desktop.Runner
	}
	return &UpdateChecker{
		Runner:  runner,
		Desktop: desktop,
		TTL:     UpdateCheckTTL,
	}
}

func (c *UpdateChecker) ttl() time.Duration {
	if c != nil && c.TTL > 0 {
		return c.TTL
	}
	return UpdateCheckTTL
}

func (c *UpdateChecker) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Invalidate clears the cached update state so the next Get probes again.
func (c *UpdateChecker) Invalidate() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.hasCache = false
	c.mu.Unlock()
}

// Get returns cached UpdateState within TTL, or runs a fresh check when expired or force is true.
func (c *UpdateChecker) Get(ctx context.Context, force bool) UpdateState {
	if c == nil || (c.Desktop == nil && c.Runner == nil) {
		return UpdateState{}
	}
	now := c.now()
	ttl := c.ttl()

	c.mu.Lock()
	if !force && c.hasCache && now.Sub(c.cachedAt) < ttl {
		st := c.cached
		c.mu.Unlock()
		return st
	}
	c.mu.Unlock()

	var st UpdateState
	if c.Desktop != nil {
		if force {
			st = c.Desktop.CheckManual(ctx)
		} else {
			st = c.Desktop.Check(ctx)
		}
	} else {
		st = c.Runner.CheckUpdate(ctx)
	}
	st.CheckedAt = now.UTC().Format(time.RFC3339)

	c.mu.Lock()
	c.hasCache = true
	c.cachedAt = now
	c.cached = st
	c.mu.Unlock()
	return st
}

// StartLogin runs `<a4sx> login` with a generous timeout, streaming safe status updates and any
// 8-character human pairing confirmation code (e.g. ABCD-EFGH) to onUpdate while scrubbing all
// secrets, tokens, and URL fragments before returning or emitting anything to the UI.
func (r *ActionRunner) StartLogin(ctx context.Context, onUpdate func(LoginState)) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action:    "login",
		CLISource: r.cliSource(),
	}

	var (
		mu          sync.Mutex
		pairingCode string
		statusLine  = TextWaitingForYouToApproveSign
		safeLines   []string
	)
	emit := func() {
		if onUpdate == nil {
			return
		}
		st := LoginState{
			InProgress:  true,
			Status:      ActionStatusPending,
			Summary:     statusLine,
			PairingCode: pairingCode,
			Output:      SanitizeOutputWithLimit(strings.Join(safeLines, "\n"), r.maxOutputBytes()),
		}
		onUpdate(st)
	}

	out, err := r.runStream(ctx, r.loginTimeout(), []string{"login"}, func(rawLine string) {
		mu.Lock()
		defer mu.Unlock()
		changed := false
		if code := ExtractPairingCode(rawLine); code != "" && code != pairingCode {
			pairingCode = code
			changed = true
		}
		sanitized := SanitizeOutputWithLimit(rawLine, 512)
		if sanitized != "" {
			safeLines = append(safeLines, sanitized)
			low := strings.ToLower(sanitized)
			switch {
			case strings.Contains(low, "no browser can be opened") || strings.Contains(low, "browser could not be opened") || strings.Contains(low, "browser launch skipped") || strings.Contains(low, "open this link in your browser"):
				statusLine = TextApproveSignInInYourBrowser
				changed = true
			case strings.Contains(low, "waiting for you to sign in") || strings.Contains(low, "approve in the browser"):
				if envDefaultOff("A4SX_NO_BROWSER") {
					statusLine = TextApproveSignInInYourBrowser
				} else {
					statusLine = TextOpenedBrowserWaitingForYouTo
				}
				changed = true
			case strings.Contains(low, "started a fresh one"):
				statusLine = TextNewSignInCode
				changed = true
			}
		}
		if changed {
			emit()
		}
	})

	mu.Lock()
	code := pairingCode
	mu.Unlock()

	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()
	if code != "" {
		res.Data = map[string]any{"pairing_code": code}
	}

	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		if first := firstNonEmptyMeaningfulLine(res.Output); first != "" && st == ActionStatusError {
			errMsg = first
		}
		res.Error = errMsg
		switch st {
		case ActionStatusCancelled:
			res.Summary = "Sign-in cancelled"
		case ActionStatusTimeout:
			res.Summary = "Sign-in timed out"
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
		default:
			res.Summary = TextCouldntSignInToA4sx
		}
		return res
	}

	res.OK = true
	res.Status = ActionStatusOK
	res.Summary = summarizeLoginSuccess(res.Output)
	return res
}

// Logout signs out of a4sx on this computer via `<a4sx> logout`.
func (r *ActionRunner) Logout(ctx context.Context) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action:    "logout",
		CLISource: r.cliSource(),
	}

	out, err := r.run(ctx, r.defaultTimeout(), []string{"logout"})
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		if first := firstNonEmptyMeaningfulLine(res.Output); first != "" && st == ActionStatusError {
			errMsg = first
		}
		res.Error = errMsg
		switch st {
		case ActionStatusTimeout:
			res.Summary = "Sign-out timed out"
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
		default:
			res.Summary = "Couldn't sign out"
		}
		return res
	}

	res.OK = true
	res.Status = ActionStatusOK
	if strings.Contains(strings.ToLower(res.Output), "not signed in") {
		res.Summary = "Already signed out"
	} else {
		res.Summary = TextSignedOutOfA4sx
	}
	return signOutConfirmed(res, out)
}

// LogoutAll signs out and deletes saved session, API key / router token, and legacy config copies
// on this computer via `<a4sx> logout --all` (mesh keys are kept).
// Note: `internal/logincmd/logout.go` only accepts `--all` (no `--json` flag) and emits plain text.
func (r *ActionRunner) LogoutAll(ctx context.Context) ActionResult {
	t0 := time.Now()
	res := ActionResult{
		Action:    "logout-all",
		CLISource: r.cliSource(),
	}

	out, err := r.run(ctx, r.runTimeout(ctx, 60*time.Second), []string{"logout", "--all"}) // up to two calls of 15 s before it removes the files
	res.ExitCode = out.ExitCode
	res.Output = r.combineSanitized(out.Stdout, out.Stderr)
	res.TookMS = time.Since(t0).Milliseconds()

	if err != nil {
		st, unavail, errMsg := classifyRunError(ctx, err)
		res.Status = st
		res.Unavailable = unavail
		if first := firstNonEmptyMeaningfulLine(res.Output); first != "" && st == ActionStatusError {
			errMsg = first
		}
		res.Error = errMsg
		switch st {
		case ActionStatusTimeout:
			res.Summary = "Sign-out timed out"
		case ActionStatusUnavailable:
			res.Summary = TextA4sxNotFound
		default:
			res.Summary = "Couldn't sign out and remove saved credentials"
		}
		return mayHaveGoneThrough(res)
	}

	res.OK = true
	res.Status = ActionStatusOK
	low := strings.ToLower(res.Output)
	if strings.Contains(low, "not signed in") && !strings.Contains(low, "removed ") {
		res.Summary = "No saved credentials found"
	} else {
		res.Summary = "Signed out and removed saved credentials"
	}
	return signOutConfirmed(res, out)
}

// signOutConfirmed: a4sx removes the sign-in here and ends with 0 also when the server didn't confirm the end of it, and
// says so only in its text. That must be the headline: whoever signs out because of a stolen computer has to know.
func signOutConfirmed(res ActionResult, out CommandOutput) ActionResult {
	raw := string(out.Stdout) + "\n" + string(out.Stderr)
	if saysCLIText(raw, a4cli.LogoutTextNotConfirmed) || saysCLIText(raw, a4cli.LogoutNoteNotConfirmed) {
		res.Status = "partial"
		res.Summary = TextSignOutNotConfirmed
	}
	if saysCLIText(raw, a4cli.LogoutRouterNote) { // it can't end itself: only the website can
		if res.Status == "partial" {
			res.Summary += " " + TextRouterTokenStays
		} else {
			res.Status = "partial"
			res.Summary = "Signed out on this computer. " + TextRouterTokenStays
		}
	}
	return res
}

// saysCLIText: out has a4sx's text tmpl, whatever stands in its {places}.
func saysCLIText(out, tmpl string) bool {
	out = strings.Join(strings.Fields(out), " ")
	for _, part := range cliTextPlaceRx.Split(tmpl, -1) {
		part = strings.Join(strings.Fields(part), " ")
		i := strings.Index(out, part)
		if i < 0 {
			return false
		}
		out = out[i+len(part):]
	}
	return true
}

var cliTextPlaceRx = regexp.MustCompile(`\{[a-z_]+\}`)

var (
	standalonePairingRx = regexp.MustCompile(`^\s*([A-Z0-9]{4}-[A-Z0-9]{4})\s*$`)
	keywordPairingRx    = regexp.MustCompile(`(?i)\b(?:code|confirm|approval|pairing)\b[^A-Za-z0-9\n]{0,24}\b([A-Z0-9]{4}-[A-Z0-9]{4})\b`)
	signedInAsRx        = regexp.MustCompile(`(?i)\bsigned in as\s+([^\s,;()]+(?:\s+\([^)\n]+\))?)`)
)

func hasUpperLetter(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

// ExtractPairingCode returns an 8-character human verification code (e.g. ABCD-EFGH) from a CLI
// login output line, ignoring URLs, query parameters, fragments, and longer secret tokens.
func ExtractPairingCode(line string) string {
	clean := ansiEscapeRx.ReplaceAllString(line, "")
	clean = urlTokenRx.ReplaceAllString(clean, " ")
	if m := standalonePairingRx.FindStringSubmatch(clean); m != nil && hasUpperLetter(m[1]) {
		return m[1]
	}
	if m := keywordPairingRx.FindStringSubmatch(clean); m != nil && hasUpperLetter(m[1]) {
		return m[1]
	}
	return ""
}

func summarizeLoginSuccess(sanitizedOutput string) string {
	low := strings.ToLower(sanitizedOutput)
	if strings.Contains(low, "confirm an email address") {
		return TextSignedInConfirmYourEmailAddress
	}
	if m := signedInAsRx.FindStringSubmatch(sanitizedOutput); m != nil {
		who := strings.TrimRight(strings.TrimSpace(m[1]), ".")
		if who != "" {
			return "Signed in as " + who
		}
	}
	return TextSignedInToA4sx
}

func isSubcommandUnavailableText(lower string) bool {
	for _, needle := range []string{
		"unknown command",
		"unknown subcommand",
		"unrecognized command",
		"unrecognized arguments",
		"invalid choice",
		"no such command",
		"not a recognized command",
		"not implemented",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isHostStatusNotSetUpText(lower string) bool {
	for _, needle := range []string{
		"orchestrator not available",
		"orchestrator unavailable",
		"orchestrator not running",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isHostStatusUnavailableText(lower string) bool {
	if isSubcommandUnavailableText(lower) {
		return true
	}
	for _, needle := range []string{
		"host-status is not available",
		"host status unavailable",
		"host-status: not found",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isPlatformNotServedText(lower string) bool {
	for _, needle := range []string{
		"errplatformnotserved",
		"platform not served",
		"platform_not_served",
		"unsupported platform",
		"no release for platform",
		"no binary served for",
		"not served for this platform",
		"update archive is served for",
		"self-update is unavailable",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

var sameVersionArrowRx = regexp.MustCompile(`v?([0-9]+(?:\.[0-9]+)+)\s*(?:->|→)\s*v?([0-9]+(?:\.[0-9]+)+)`)

func isAlreadyUpToDateText(lower string) bool {
	if m := sameVersionArrowRx.FindStringSubmatch(lower); m != nil && m[1] == m[2] {
		return true
	}
	for _, needle := range []string{
		"already up to date",
		"already up-to-date",
		"up to date",
		"up-to-date",
		"no update available",
		"already on the latest",
		"already at latest",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func summarizeHostStatus(m map[string]any) string {
	var parts []string
	snap, _ := m["snapshot"].(map[string]any)
	journal, _ := m["journal"].(map[string]any)

	if orchRunning, ok := m["orchestrator_running"].(bool); ok {
		draining, _ := snap["draining"].(bool)
		switch {
		case draining:
			parts = append(parts, "orchestrator draining")
		case orchRunning:
			parts = append(parts, "orchestrator running")
		default:
			parts = append(parts, "orchestrator stopped")
		}
	} else if st := firstStringField(m, "state", "status", "orchestrator_state"); st != "" {
		parts = append(parts, "orchestrator "+st)
	} else if running, ok := m["running"].(bool); ok {
		if running {
			parts = append(parts, "orchestrator running")
		} else {
			parts = append(parts, "orchestrator stopped")
		}
	}

	if journal != nil {
		if jState := firstStringField(journal, "state"); jState != "" && jState != "idle" {
			parts = append(parts, "journal "+jState)
		}
		if tv := firstStringField(journal, "target_version"); tv != "" {
			parts = append(parts, "target v"+strings.TrimPrefix(tv, "v"))
		}
	}

	if ver := firstStringField(m, "version", "cli_version", "orchestrator_version"); ver != "" {
		parts = append(parts, "v"+strings.TrimPrefix(ver, "v"))
	}

	if snap != nil {
		if targets, ok := snap["targets"].([]any); ok {
			n := len(targets)
			healthy := 0
			for _, item := range targets {
				tm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if lh, _ := tm["local_healthy"].(bool); lh {
					healthy++
				} else if ts, _ := tm["state"].(string); ts == "healthy" {
					healthy++
				}
			}
			cellLabel := fmt.Sprintf("%d cells", n)
			if n == 1 {
				cellLabel = "1 cell"
			}
			if n > 0 {
				parts = append(parts, fmt.Sprintf("%s (%d healthy)", cellLabel, healthy))
			} else {
				parts = append(parts, cellLabel)
			}
		}
	} else if n, ok := countField(m, "running_cells", "managed_cells", "cells"); ok {
		if n == 1 {
			parts = append(parts, "1 cell")
		} else {
			parts = append(parts, fmt.Sprintf("%d cells", n))
		}
	}

	if len(parts) == 0 {
		return "Host orchestrator reachable"
	}
	return strings.Join(parts, " · ")
}

func firstStringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func countField(m map[string]any, keys ...string) (int, bool) {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case float64:
			return int(x), true
		case int:
			return x, true
		case []any:
			return len(x), true
		}
	}
	return 0, false
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			return t
		}
	}
	return ""
}

// firstNonEmptyMeaningfulLine skips benign CLI progress headers like "signing in to http://..."
// so error toasts surface the actual failure reason.
func firstNonEmptyMeaningfulLine(s string) string {
	fallback := ""
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if fallback == "" {
			fallback = t
		}
		low := strings.ToLower(t)
		if strings.HasPrefix(low, "signing in to ") || strings.HasPrefix(low, "open this url") || strings.HasPrefix(low, "connecting to ") {
			continue
		}
		return t
	}
	return fallback
}

func isJSONOpeningLine(s string) bool {
	t := strings.TrimSpace(s)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

// extractJSONErrorMessage extracts a human-readable error message from a decoded
// CLI JSON object (checking "error", "say", and "message" in order) and scrubs
// any pairing secrets or sensitive tokens. Returns "" if no message is present.
func extractJSONErrorMessage(parsed map[string]any) string {
	if len(parsed) == 0 {
		return ""
	}
	format := func(msg string) string {
		msg = strings.TrimSpace(msg)
		if msg == "" {
			return ""
		}
		return SanitizeOutputWithLimit(scrubCellPairingSecrets(msg), 512)
	}
	if rawErr, has := parsed["error"]; has && rawErr != nil {
		switch e := rawErr.(type) {
		case string:
			if msg := format(e); msg != "" {
				return msg
			}
		case map[string]any:
			if s := firstStringField(e, "message", "detail", "reason", "code"); s != "" {
				if msg := format(s); msg != "" {
					return msg
				}
			}
		}
	}
	if rawSay, has := parsed["say"]; has && rawSay != nil {
		var parts []string
		switch xs := rawSay.(type) {
		case []any:
			for _, item := range xs {
				if s, ok := item.(string); ok {
					if t := strings.TrimSpace(s); t != "" {
						parts = append(parts, t)
					}
				}
			}
		case []string:
			for _, s := range xs {
				if t := strings.TrimSpace(s); t != "" {
					parts = append(parts, t)
				}
			}
		case string:
			if t := strings.TrimSpace(xs); t != "" {
				parts = append(parts, t)
			}
		}
		if len(parts) > 0 {
			if msg := format(strings.Join(parts, " ")); msg != "" {
				return msg
			}
		}
	}
	if s, ok := parsed["message"].(string); ok {
		if msg := format(s); msg != "" {
			return msg
		}
	}
	return ""
}

// decodeSanitizedJSONObject decodes a JSON stdout payload, extracts structured CLI errors,
// and recursively strips/redacts any sensitive fields before returning it to the UI.
func decodeSanitizedJSONObject(raw []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var v any
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return nil, errors.New(plainAnswer(string(trimmed)))
	}
	if v == nil {
		return nil, nil
	}
	if m, ok := v.(map[string]any); ok {
		if rawErr, has := m["error"]; has && rawErr != nil {
			if msg := cliErrorMessage(rawErr); msg != "" {
				return nil, errors.New(SanitizeOutputWithLimit(msg, 512))
			}
		}
		if sanitized, ok := SanitizeValue(m).(map[string]any); ok {
			return sanitized, nil
		}
		return map[string]any{}, nil
	}
	return map[string]any{"result": SanitizeValue(v)}, nil
}

// notPlainRx finds what isn't plain words: raw program errors, addresses, and anything like a code or a key.
var notPlainRx = regexp.MustCompile(`(?i)^[^\p{L}«]|traceback|panic:|goroutine|\w(?:error|exception)\b.*:|exit status|errno|\.(?:go|py)\b|0x[0-9a-f]` +
	`|^(?:open|dial|read|write|l?stat|exec|fork\S*|get|post) .+: |redacted|://|(?-i:\b[A-Z0-9]{4}-?[A-Z0-9]{4}\b)|[a-z0-9_+/=-]{24}`)

// plainAnswer is the first line of an answer that isn't JSON, if it is in plain words.
func plainAnswer(raw string) string {
	line := strings.TrimPrefix(firstNonEmptyLine(scrubCellPairingSecrets(raw)), "a4sx: ")
	if notPlainRx.MatchString(line) || len(strings.Fields(line)) < 3 || len(line) > 300 {
		return TextAnswerNotReadable
	}
	return line
}

var rawCLITechNoiseRx = regexp.MustCompile(`(?i)\busage:\s|\bunrecognized arguments?\b|\bunrecognized option\b|\bunrecognized flag\b|\binvalid choice\b|\bexit status\b|\bexit code\b|\binvalid character\b|\bunexpected end of json input\b|\bcannot unmarshal\b|\bjson:\s`)

// plainCLIErrorLine returns the first plain line from CLI output or error text,
// filtering out raw usage banners, argparse errors, exit codes, and Go JSON decode errors.
// When no plain line remains, fallback is returned.
func plainCLIErrorLine(output, fallback string) string {
	for _, raw := range strings.Split(scrubCellPairingSecrets(output), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || isJSONOpeningLine(line) {
			continue
		}
		if rawCLITechNoiseRx.MatchString(line) {
			continue
		}
		if !strings.HasPrefix(line, "a4sx: ") && notPlainRx.MatchString(line) {
			continue
		}
		if len(line) > 300 {
			continue
		}
		return line
	}
	return fallback
}

// --- Output & JSON sanitization ---

var (
	ansiEscapeRx    = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	pemPrivateKeyRx = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	urlTokenRx      = regexp.MustCompile(`(?:https?|wss?|a4sx)://[^\s"'<>)\]]+`)
	authHeaderRx    = regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*)(bearer|basic|token)\s+[^\s"',;}\]]+`)
	bearerWordRx    = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	jsonSecretKV    = regexp.MustCompile(`(?i)("(?:[a-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|cell[_-]?key|join[_-]?key|private[_-]?key|pairing[_-]?code|cell[_-]?code|claim[_-]?code|invite[_-]?code|one[_-]?time[_-]?code|authorization|credential|cookie|jwt|session[_-]?key|bearer|sign[_-]?in[_-]?url|signin[_-]?url|login[_-]?url|auth[_-]?url)[a-z0-9_.-]*)"\s*:\s*)"(?:[^"\\]|\\.)*"`)
	plainSecretKV   = regexp.MustCompile(`(?i)\b([a-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|cell[_-]?key|join[_-]?key|private[_-]?key|pairing[_-]?code|cell[_-]?code|claim[_-]?code|invite[_-]?code|one[_-]?time[_-]?code|authorization|credential|cookie|jwt|session[_-]?key|sign[_-]?in[_-]?url|signin[_-]?url|login[_-]?url|auth[_-]?url)[a-z0-9_.-]*\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;}\]]+)`)
	jwtRx           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	prefixedTokenRx = regexp.MustCompile(`a4sx_(?:tok|key|sec|pat|join|mpc|mcc|minv|rt)_[A-Za-z0-9._-]{4,}\b|\b(?:amdx_[A-Za-z0-9._-]{6,}|(?:ge_(?:sess|read)|clm|tok|pat|ghp|gho|ghu|ghs|sk_live|sk_test|pk_live|pk_test)_[A-Za-z0-9._-]{4,})\b|\b(?:sk|tok|key|sec)-[A-Za-z0-9._-]{12,}\b`)
)

// SanitizeOutput strips ANSI codes, URL fragments/credentials/sensitive query params,
// bearer tokens, keys, and secrets, capping output at DefaultMaxOutputBytes.
func SanitizeOutput(s string) string {
	return SanitizeOutputWithLimit(s, DefaultMaxOutputBytes)
}

// SanitizeOutputWithLimit sanitizes s and truncates it cleanly to maxBytes.
func SanitizeOutputWithLimit(s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = plainChars(ansiEscapeRx.ReplaceAllString(s, ""))
	s = pemPrivateKeyRx.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	s = urlTokenRx.ReplaceAllStringFunc(s, redactURLMatch)
	s = authHeaderRx.ReplaceAllString(s, "${1}${2} [REDACTED]")
	s = bearerWordRx.ReplaceAllString(s, "${1} [REDACTED]")
	s = jsonSecretKV.ReplaceAllString(s, `${1}"[REDACTED]"`)
	s = plainSecretKV.ReplaceAllString(s, `${1}[REDACTED]`)
	s = jwtRx.ReplaceAllString(s, "[REDACTED]")
	s = prefixedTokenRx.ReplaceAllString(s, "[REDACTED]")
	s = strings.TrimSpace(s)

	if maxBytes > 0 && len(s) > maxBytes {
		const suffix = "\n… (output truncated)"
		cut := maxBytes - len(suffix)
		if cut < 0 {
			cut = maxBytes
			return s[:cut]
		}
		return strings.TrimRight(s[:cut], " \t\n") + suffix
	}
	return s
}

func redactURLMatch(raw string) string {
	// Keep trailing sentence punctuation outside the URL.
	trimmed := raw
	trail := ""
	for len(trimmed) > 0 {
		last := trimmed[len(trimmed)-1]
		if last == '.' || last == ',' || last == ';' || last == ':' {
			trail = string(last) + trail
			trimmed = trimmed[:len(trimmed)-1]
			continue
		}
		break
	}
	return redactURL(trimmed) + trail
}

func redactURL(raw string) string {
	// Always strip URL fragments first so fragments can never survive even if URL parsing fails.
	if hash := strings.IndexByte(raw, '#'); hash >= 0 {
		raw = raw[:hash]
	}
	u, err := url.Parse(raw)
	if err != nil {
		if q := strings.IndexByte(raw, '?'); q >= 0 {
			return raw[:q] + "?[REDACTED]"
		}
		return raw
	}
	u.Fragment = ""
	u.RawFragment = ""
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	if u.RawQuery != "" {
		q := u.Query()
		changed := false
		for k := range q {
			if isSensitiveKey(k) {
				q.Set(k, "REDACTED")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	// Redact embedded token path segments in pairing/sign-in URLs.
	lowerPath := strings.ToLower(u.Path)
	for _, prefix := range []string{"/pair/", "/join/", "/signin/", "/sign-in/", "/login/", "/claim/", "/auth/token/"} {
		if idx := strings.Index(lowerPath, prefix); idx >= 0 {
			u.Path = u.Path[:idx+len(prefix)] + "REDACTED"
			u.RawPath = ""
			break
		}
	}
	return u.String()
}

func isSensitiveKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	for _, needle := range []string{
		"token", "secret", "password", "passwd", "pwd",
		"api_key", "apikey", "cell_key", "join_key", "private_key", "session_key",
		"pairing", "authorization", "auth_url", "auth_code", "credential",
		"cookie", "jwt", "bearer", "sig", "signature", "nonce", "otp",
		"sign_in_url", "signin_url", "login_url",
		"claim_url", "approve_url", "approval_url",
	} {
		if strings.Contains(lk, needle) {
			return true
		}
	}
	return lk == "key" || lk == "code" || lk == "auth"
}

func isNumericTokenCounter(k string, v any) bool {
	switch v.(type) {
	case float64, int, int64:
	default:
		return false
	}
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "tokens_today", "tokens_used", "tokens_limit", "total_tokens",
		"input_tokens", "output_tokens", "prompt_tokens", "completion_tokens", "token_count":
		return true
	}
	return false
}

// SanitizeValue recursively strips/redacts sensitive keys and secret string values from decoded JSON.
func SanitizeValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if isSensitiveKey(k) && !isNumericTokenCounter(k, val) {
				out[k] = "[REDACTED]"
				continue
			}
			out[k] = SanitizeValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = SanitizeValue(item)
		}
		return out
	case string:
		return SanitizeOutputWithLimit(x, DefaultMaxOutputBytes)
	default:
		return v
	}
}
