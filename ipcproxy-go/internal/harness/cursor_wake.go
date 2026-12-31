package harness

// Cursor Agent CLI auto-wake driver (plan).
//
// Uses Cursor's official headless print+resume CLI interface:
//   cursor-agent -p --resume <chatId> --output-format json [--workspace <dir>] <pointerPrompt>
//
// Strictly gated behind A4SX_AUTO_WAKE_CURSOR=1 (default OFF). Never uses --continue or
// unbound resume, never passes untrusted peer body text on CLI argv, passes a sanitized
// environment to cursor-agent, and falls back cleanly when the CLI binary is unavailable.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
)

const (
	// CursorAutoWakeEnv enables Cursor CLI auto-wake when set to "1" (default OFF).
	CursorAutoWakeEnv = "A4SX_AUTO_WAKE_CURSOR"
	// CursorAgentBinEnv optionally specifies an explicit path to the cursor-agent / agent binary.
	CursorAgentBinEnv = "A4SX_CURSOR_AGENT_BIN"
	// CursorChatIDEnv optionally supplies a pre-bound Cursor chat ID at startup.
	CursorChatIDEnv = "A4SX_CURSOR_CHAT_ID"
	// CursorWorkspaceEnv optionally supplies a Cursor workspace directory at startup.
	CursorWorkspaceEnv = "A4SX_CURSOR_WORKSPACE"

	cursorAgentBinary   = "cursor-agent"
	cursorWorkspaceMax  = 4096
	cursorWakeWaitDelay = 2 * time.Second
)

var (
	// cursorChatIDRe matches valid Cursor chat IDs strictly (never starts with '-', no whitespace).
	cursorChatIDRe = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9_-]{0,127}\z`)
	cursorCtrlRe   = regexp.MustCompile(`[\x00-\x1f\x7f]`)

	ErrCursorWakeDisabled = errors.New("cursor_wake_disabled")
	ErrCursorChatUnbound  = errors.New("cursor_chat_unbound")
	ErrCursorBadChatID    = errors.New("cursor_bad_chat_id")
	ErrCursorBadWorkspace = errors.New("cursor_bad_workspace")
	ErrCursorBadShortRef  = errors.New("cursor_bad_short_ref")
	ErrCursorCLINotFound  = errors.New("cursor_cli_not_found")
)

// CursorAutoWakeEnabled reports whether A4SX_AUTO_WAKE_CURSOR is explicitly enabled ("1").
func CursorAutoWakeEnabled() bool {
	return os.Getenv(CursorAutoWakeEnv) == "1"
}

// CursorWakeEnv returns a sanitized subprocess environment for cursor-agent, stripping
// A4SX_*, AGENT_MDX_*, cell/key, and unrelated harness env vars (matching Grok's sanitized env).
func CursorWakeEnv(base []string) []string {
	return SanitizedWakeEnv(base)
}

// ValidCursorChatID reports whether id is a valid Cursor chat session identifier.
func ValidCursorChatID(id string) bool {
	return cursorChatIDRe.MatchString(id)
}

// ValidCursorWorkspace reports whether dir is empty (optional) or a safe workspace path argument.
func ValidCursorWorkspace(dir string) bool {
	if dir == "" {
		return true
	}
	if len(dir) > cursorWorkspaceMax || strings.HasPrefix(dir, "-") || cursorCtrlRe.MatchString(dir) {
		return false
	}
	return true
}

// BuildCursorWakeArgs constructs the direct-argv slice for `cursor-agent -p --resume <chatId> ...`.
// Only the fixed pointer prompt referencing shortRef is passed; untrusted peer text is never included.
func BuildCursorWakeArgs(chatID, workspace, shortRef string) ([]string, error) {
	if chatID == "" {
		return nil, ErrCursorChatUnbound
	}
	if !ValidCursorChatID(chatID) {
		return nil, ErrCursorBadChatID
	}
	if !ValidCursorWorkspace(workspace) {
		return nil, ErrCursorBadWorkspace
	}
	if !agyattach.ShortRefRe.MatchString(shortRef) {
		return nil, ErrCursorBadShortRef
	}
	args := []string{
		"-p",
		"--resume", chatID,
		"--output-format", "json",
	}
	if workspace != "" {
		args = append(args, "--workspace", workspace)
	}
	args = append(args, fmt.Sprintf(agyattach.FixedPointerFmt, shortRef))
	return args, nil
}

// CursorCommandRunner executes a single direct-argv subprocess (abstracted for tests).
type CursorCommandRunner interface {
	Run(ctx context.Context, bin string, args []string) error
}

// CursorExecRunner runs the Cursor Agent CLI directly via exec.CommandContext (never a shell),
// with a sanitized environment. Post-start failures or timeouts report UncertainErr{Kind: "not_known"}.
type CursorExecRunner struct{}

func (CursorExecRunner) Run(ctx context.Context, bin string, args []string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = CursorWakeEnv(os.Environ())
	cmd.WaitDelay = cursorWakeWaitDelay
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := cmd.Wait(); err != nil {
		return &UncertainErr{Kind: "not_known", Err: err}
	}
	return nil
}

// CursorWaker invokes Cursor Agent CLI (`cursor-agent -p --resume <chatId>`) to wake a bound chat.
type CursorWaker struct {
	BinPath   string
	ChatID    string
	Workspace string
	Timeout   time.Duration
	Runner    CursorCommandRunner
	LookPath  func(string) (string, error)
	EnabledFn func() bool
}

func validCursorBinPath(p string) bool {
	return p != "" && !strings.HasPrefix(p, "-") && !cursorCtrlRe.MatchString(p)
}

// ResolveBin locates the cursor-agent binary via explicit BinPath, A4SX_CURSOR_AGENT_BIN, or PATH.
func (w *CursorWaker) ResolveBin() (string, error) {
	if p := strings.TrimSpace(w.BinPath); p != "" {
		if !validCursorBinPath(p) {
			return "", ErrCursorCLINotFound
		}
		return p, nil
	}
	if p := strings.TrimSpace(os.Getenv(CursorAgentBinEnv)); p != "" {
		if !validCursorBinPath(p) {
			return "", ErrCursorCLINotFound
		}
		return p, nil
	}
	lp := w.LookPath
	if lp == nil {
		lp = exec.LookPath
	}
	p, err := lp(cursorAgentBinary)
	if err != nil || strings.TrimSpace(p) == "" {
		return "", ErrCursorCLINotFound
	}
	return p, nil
}

// Wake resumes the strictly bound Cursor chat with a fixed pointer prompt for shortRef.
func (w *CursorWaker) Wake(ctx context.Context, shortRef string) error {
	if w == nil {
		return ErrCursorWakeDisabled
	}
	enabled := w.EnabledFn
	if enabled == nil {
		enabled = CursorAutoWakeEnabled
	}
	if !enabled() {
		return ErrCursorWakeDisabled
	}
	args, err := BuildCursorWakeArgs(w.ChatID, w.Workspace, shortRef)
	if err != nil {
		return err
	}
	bin, err := w.ResolveBin()
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := w.Timeout
	if timeout <= 0 {
		timeout = WakeTurnLimitFromEnv(os.Getenv)
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	runner := w.Runner
	if runner == nil {
		runner = CursorExecRunner{}
	}
	return runner.Run(tctx, bin, args)
}
