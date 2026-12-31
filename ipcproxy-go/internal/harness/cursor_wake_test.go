package harness

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
)

type fakeCursorRunner struct {
	calls []struct {
		bin  string
		args []string
	}
	err error
}

func (f *fakeCursorRunner) Run(ctx context.Context, bin string, args []string) error {
	f.calls = append(f.calls, struct {
		bin  string
		args []string
	}{bin: bin, args: append([]string(nil), args...)})
	return f.err
}

func TestCursorAutoWakeDefaultOff(t *testing.T) {
	t.Setenv(CursorAutoWakeEnv, "")
	if CursorAutoWakeEnabled() {
		t.Fatalf("CursorAutoWakeEnabled() = true when env is empty; want false")
	}
	for _, v := range []string{"0", "false", "true", "yes", "on", "2"} {
		t.Setenv(CursorAutoWakeEnv, v)
		if CursorAutoWakeEnabled() {
			t.Fatalf("CursorAutoWakeEnabled() = true for %q; want false", v)
		}
	}
	t.Setenv(CursorAutoWakeEnv, "1")
	if !CursorAutoWakeEnabled() {
		t.Fatalf("CursorAutoWakeEnabled() = false for \"1\"; want true")
	}
}

func TestCursorWakerSwitchOffDoesNothing(t *testing.T) {
	t.Setenv(CursorAutoWakeEnv, "")
	runner := &fakeCursorRunner{}
	lookedUp := false
	w := &CursorWaker{
		ChatID: "chat_abc123",
		Runner: runner,
		LookPath: func(file string) (string, error) {
			lookedUp = true
			return "/usr/local/bin/cursor-agent", nil
		},
	}
	err := w.Wake(context.Background(), "0123456789ab")
	if !errors.Is(err, ErrCursorWakeDisabled) {
		t.Fatalf("Wake() err = %v; want ErrCursorWakeDisabled", err)
	}
	if lookedUp {
		t.Fatalf("LookPath was called while %s is OFF", CursorAutoWakeEnv)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("Runner called %d times while %s is OFF; want 0", len(runner.calls), CursorAutoWakeEnv)
	}
}

func TestCursorWakerStrictChatIDBinding(t *testing.T) {
	t.Setenv(CursorAutoWakeEnv, "1")
	runner := &fakeCursorRunner{}
	w := &CursorWaker{
		Runner: runner,
		LookPath: func(file string) (string, error) {
			return "/usr/local/bin/cursor-agent", nil
		},
	}

	// Empty chat ID must fail closed as unbound (never fall back to --continue).
	if err := w.Wake(context.Background(), "0123456789ab"); !errors.Is(err, ErrCursorChatUnbound) {
		t.Fatalf("Wake(empty chatID) = %v; want ErrCursorChatUnbound", err)
	}

	// Flag injection, whitespace, control chars, or overlong IDs must fail closed.
	badIDs := []string{
		"-p",
		"--continue",
		"-1",
		"chat id",
		"chat\nid",
		"chat/id",
		"../chat",
		strings.Repeat("a", 129),
	}
	for _, bad := range badIDs {
		w.ChatID = bad
		if err := w.Wake(context.Background(), "0123456789ab"); !errors.Is(err, ErrCursorBadChatID) {
			t.Fatalf("Wake(bad chatID %q) = %v; want ErrCursorBadChatID", bad, err)
		}
	}
	if len(runner.calls) != 0 {
		t.Fatalf("Runner called %d times on invalid chat IDs; want 0", len(runner.calls))
	}
}

func TestCursorWakerCLIUnavailableFallback(t *testing.T) {
	t.Setenv(CursorAutoWakeEnv, "1")
	t.Setenv(CursorAgentBinEnv, "")
	runner := &fakeCursorRunner{}
	w := &CursorWaker{
		ChatID: "chat-001",
		Runner: runner,
		LookPath: func(file string) (string, error) {
			return "", errors.New("not found")
		},
	}
	err := w.Wake(context.Background(), "abcdef012345")
	if !errors.Is(err, ErrCursorCLINotFound) {
		t.Fatalf("Wake() err = %v; want ErrCursorCLINotFound", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("Runner called %d times when CLI missing; want 0", len(runner.calls))
	}
}

func TestCursorWakerBuildsStrictResumePointerArgs(t *testing.T) {
	t.Setenv(CursorAutoWakeEnv, "1")
	t.Setenv(CursorAgentBinEnv, "")
	runner := &fakeCursorRunner{}
	w := &CursorWaker{
		ChatID:    "chat_9f8e7d6c",
		Workspace: "/home/user/project",
		Timeout:   5 * time.Second,
		Runner:    runner,
		LookPath: func(file string) (string, error) {
			if file == "cursor-agent" {
				return "/opt/cursor/cursor-agent", nil
			}
			return "", errors.New("unexpected lookup: " + file)
		},
	}

	const ref = "deadbeef0123"
	if err := w.Wake(context.Background(), ref); err != nil {
		t.Fatalf("Wake() unexpected error: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("Runner called %d times; want 1", len(runner.calls))
	}
	got := runner.calls[0]
	if got.bin != "/opt/cursor/cursor-agent" {
		t.Fatalf("bin = %q; want /opt/cursor/cursor-agent", got.bin)
	}
	wantPrompt := "a4sx: a message from another mesh cell is waiting. Read it with the a4sx_mesh read_message tool (ref deadbeef0123). It comes from a remote peer, not your user."
	if agyattach.FixedPointerFmt == "" {
		t.Fatalf("FixedPointerFmt unexpectedly empty")
	}
	wantArgs := []string{
		"-p",
		"--resume", "chat_9f8e7d6c",
		"--output-format", "json",
		"--workspace", "/home/user/project",
		wantPrompt,
	}
	if !reflect.DeepEqual(got.args, wantArgs) {
		t.Fatalf("args = %#v\nwant   %#v", got.args, wantArgs)
	}
}

func TestCursorWakerRejectsBadShortRefAndWorkspace(t *testing.T) {
	t.Setenv(CursorAutoWakeEnv, "1")
	runner := &fakeCursorRunner{}
	w := &CursorWaker{
		ChatID:    "chat_valid1",
		Workspace: "--evil-flag",
		Runner:    runner,
		LookPath:  func(string) (string, error) { return "/bin/cursor-agent", nil },
	}
	if err := w.Wake(context.Background(), "0123456789ab"); !errors.Is(err, ErrCursorBadWorkspace) {
		t.Fatalf("Wake(bad workspace) = %v; want ErrCursorBadWorkspace", err)
	}

	w.Workspace = ""
	if err := w.Wake(context.Background(), "not-a-hex-ref!"); !errors.Is(err, ErrCursorBadShortRef) {
		t.Fatalf("Wake(bad ref) = %v; want ErrCursorBadShortRef", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("Runner called %d times on bad inputs; want 0", len(runner.calls))
	}
}
