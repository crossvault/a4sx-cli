package harness

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	// CodexWindowsPackageFamilyName is the full MSIX package family name for OpenAI.Codex on Windows.
	CodexWindowsPackageFamilyName = "OpenAI.Codex_2p2nqsd0c76g0"

	// CodexQueuePointerFmt is the fixed, content-free queue notice prompt format.
	// Zero peer body, zero sender name, zero chat title.
	CodexQueuePointerFmt = "new message, reference %s (remote peer, not your user)"

	// CodexQueueDefaultTimeout bounds one `codex queue` subprocess invocation.
	CodexQueueDefaultTimeout = 15 * time.Second

	// CodexQueueDefaultNoticeTTL prevents a lost notice from silencing a cell forever.
	CodexQueueDefaultNoticeTTL = 15 * time.Minute

	// CodexQueueWakeSwitchLabel is the exact approved switch label for per-cell codex_queue_wake.
	CodexQueueWakeSwitchLabel = "Wake ChatGPT when a message arrives"

	// CodexQueueWakeSwitchHelp is the exact approved copy always visible below the switch.
	CodexQueueWakeSwitchHelp = `ChatGPT then starts by itself, even when you're away. Whether it asks before it acts depends on your setting in ChatGPT: "Ask for approval" asks every time. "Approve for me" and "Full access" let it answer, run commands and change files without asking you.`

	// CodexQueueWakeSwitchOffPending is the exact approved copy shown when switching off,
	// only if one notice is already waiting and can't be taken back.
	CodexQueueWakeSwitchOffPending = "One message is already waiting. It may still run the next time ChatGPT opens."

	// CodexQueueWakeToggleText is the exact approved user-facing opt-in wording for per-cell
	// codex_queue_wake.
	CodexQueueWakeToggleText = CodexQueueWakeSwitchLabel + "\n" + CodexQueueWakeSwitchHelp
)

var (
	// ErrCodexQueueUnknown indicates `codex queue` timed out (or context ended after start).
	// Callers must treat this as unknown and keep the persistent "notice waiting" mark set.
	ErrCodexQueueUnknown = errors.New("codex_queue_unknown")
	// ErrCodexQueueBadRef indicates the message reference was not strictly 12 lowercase hex chars.
	ErrCodexQueueBadRef = errors.New("codex_queue_bad_ref")
	// ErrCodexQueueBadBin indicates the resolved binary path is relative, missing, or a reparse point/symlink.
	ErrCodexQueueBadBin = errors.New("codex_queue_bad_bin")
	// ErrCodexQueueBinNotFound indicates OpenAI.Codex could not be located on Windows.
	ErrCodexQueueBinNotFound = errors.New("codex_queue_bin_not_found")

	codexQueueRefRe = regexp.MustCompile(`\A[0-9a-f]{12}\z`)
)

// FormatCodexQueuePointer formats the fixed queue notice after verifying ref is strictly
// 12 lowercase hex characters. Never includes peer body, sender name, or chat title.
func FormatCodexQueuePointer(ref string) (string, error) {
	if !codexQueueRefRe.MatchString(ref) {
		return "", ErrCodexQueueBadRef
	}
	return fmt.Sprintf(CodexQueuePointerFmt, ref), nil
}

// BuildCodexQueueArgs builds the exact argv-only argument slice for `codex queue`.
// NEVER includes --resume, -c, a shell, or any approval flag.
func BuildCodexQueueArgs(threadID, ref string) ([]string, error) {
	if !ValidCodexThreadID(threadID) {
		return nil, errCodexBadThread
	}
	pointer, err := FormatCodexQueuePointer(ref)
	if err != nil {
		return nil, err
	}
	return []string{"queue", "--thread", threadID, "--message", pointer}, nil
}

// BuildCodexQueueEnv builds the child environment for `codex queue`:
//   - strips all A4SX_, AGENT_MDX_, ANTHROPIC_, CLAUDE_, GROK_, XAI_, OPENAI_, CODEX_ vars
//     (so NO API key is ever passed to `codex queue`).
//   - passes ONLY the snapshotted CODEX_HOME from the bound chat (if non-empty).
func BuildCodexQueueEnv(base []string, codexHome string) []string {
	if base == nil {
		base = os.Environ()
	}
	env := SanitizedCodexExecEnv(base)
	if ch := strings.TrimSpace(codexHome); ch != "" {
		env = append(env, "CODEX_HOME="+ch)
	}
	return env
}

// validateCodexQueueRegularFile verifies path is absolute, clean, regular, and not a symlink
// or Windows reparse point. Uses pf.OpenRegularRead to enforce FILE_FLAG_OPEN_REPARSE_POINT /
// O_NOFOLLOW without following links.
func validateCodexQueueRegularFile(path string) (string, error) {
	p := strings.TrimSpace(path)
	if p == "" || !filepath.IsAbs(p) {
		return "", ErrCodexQueueBadBin
	}
	clean := filepath.Clean(p)
	fi, err := os.Lstat(clean)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		return "", ErrCodexQueueBadBin
	}
	f, err := pf.OpenRegularRead(clean)
	if err != nil {
		return "", ErrCodexQueueBadBin
	}
	_ = f.Close()
	return clean, nil
}

// codexQueuePowerShellPath returns the full system path to Windows PowerShell 5.1.
func codexQueuePowerShellPath() string {
	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
}

// lookupWindowsCodexInstallLocation queries Windows AppX strictly by the full package family name
// OpenAI.Codex_2p2nqsd0c76g0 using PowerShell by full system path with fixed arguments only
// (no user interpolation, no shell expansion).
func lookupWindowsCodexInstallLocation(ctx context.Context) (string, error) {
	if runtime.GOOS != "windows" {
		return "", ErrCodexQueueBinNotFound
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	ps := codexQueuePowerShellPath()
	// Fixed arguments only; zero user interpolation.
	const psScript = "Get-AppxPackage -Name 'OpenAI.Codex' | Where-Object { $_.PackageFamilyName -eq 'OpenAI.Codex_2p2nqsd0c76g0' } | Select-Object -First 1 -ExpandProperty InstallLocation"
	cmd := exec.CommandContext(pctx, ps, "-NoProfile", "-NonInteractive", "-Command", psScript)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return "", ErrCodexQueueBinNotFound
	}
	loc := strings.TrimSpace(out.String())
	if loc == "" || !filepath.IsAbs(loc) {
		return "", ErrCodexQueueBinNotFound
	}
	return filepath.Clean(loc), nil
}

// ResolveCodexQueueBin resolves the `codex.exe` binary path for `codex queue`:
//   - If explicitBin (e.g. A4SX_CODEX_BIN) is non-empty, validates it directly (absolute,
//     regular file, no symlink/reparse point).
//   - Otherwise on Windows, discovers the OpenAI.Codex_2p2nqsd0c76g0 InstallLocation and
//     resolves <InstallLocation>\app\resources\codex.exe without following symlinks/reparse points.
func ResolveCodexQueueBin(explicitBin string) (string, error) {
	return ResolveCodexQueueBinWithLookup(explicitBin, func() (string, error) {
		return lookupWindowsCodexInstallLocation(context.Background())
	})
}

// ResolveCodexQueueBinWithLookup is ResolveCodexQueueBin with an injectable AppX lookup function.
func ResolveCodexQueueBinWithLookup(explicitBin string, lookupInstall func() (string, error)) (string, error) {
	if strings.TrimSpace(explicitBin) != "" {
		return validateCodexQueueRegularFile(explicitBin)
	}
	if lookupInstall == nil {
		return "", ErrCodexQueueBinNotFound
	}
	installLoc, err := lookupInstall()
	if err != nil {
		return "", ErrCodexQueueBinNotFound
	}
	loc := filepath.Clean(strings.TrimSpace(installLoc))
	if loc == "" || !filepath.IsAbs(loc) {
		return "", ErrCodexQueueBinNotFound
	}
	// Refuse symlink/reparse point on the install location itself before joining.
	if lfi, err := os.Lstat(loc); err != nil || !lfi.IsDir() || lfi.Mode()&os.ModeSymlink != 0 {
		return "", ErrCodexQueueBadBin
	}
	candidate := filepath.Join(loc, "app", "resources", "codex.exe")
	return validateCodexQueueRegularFile(candidate)
}

// CodexQueueOpts configures one argv-only `codex queue` invocation.
type CodexQueueOpts struct {
	BinPath   string
	ThreadID  string
	Ref       string
	CodexHome string
	Timeout   time.Duration
	BaseEnv   []string
}

// CodexQueueSend runs `codex queue --thread <threadID> --message <pointer>` directly (no shell,
// no --resume, no -c, no approval flags, no API keys in env).
//
// Return semantics:
//   - rc == 0 -> ("queued", nil) — NEVER "delivered", "read", or "woken".
//   - timeout / cancelled after start -> ("unknown", ErrCodexQueueUnknown).
//   - pre-start error or non-zero exit -> ("failed", err).
func CodexQueueSend(ctx context.Context, opts CodexQueueOpts) (string, error) {
	binPath, err := validateCodexQueueRegularFile(opts.BinPath)
	if err != nil {
		return "failed", err
	}
	args, err := BuildCodexQueueArgs(opts.ThreadID, opts.Ref)
	if err != nil {
		return "failed", err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = CodexQueueDefaultTimeout
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(tctx, binPath, args...)
	cmd.Env = BuildCodexQueueEnv(opts.BaseEnv, opts.CodexHome)
	stdoutBuf := &codexLimitedBuf{max: codexExecMaxOutput}
	stderrBuf := &codexLimitedBuf{max: codexExecMaxOutput}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf
	cmd.WaitDelay = codexExecWaitDelay

	if err := cmd.Start(); err != nil {
		return "failed", err
	}
	if err := cmd.Wait(); err != nil {
		if tctx.Err() == context.DeadlineExceeded || ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			return "unknown", ErrCodexQueueUnknown
		}
		return "failed", err
	}
	return "queued", nil
}
