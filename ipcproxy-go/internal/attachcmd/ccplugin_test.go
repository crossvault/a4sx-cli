package attachcmd

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
)

// #3349 S6: `cell attach` registers the plugin with Claude Code (ccplugin.RegisterWithClaudeCtx, within the 15 s
// budget) after writing its files, and says why when it couldn't. The real `claude` is never run here.
func TestCCPluginRegistersWithClaude(t *testing.T) {
	oi, or := installClaudeCode, registerWithClaude
	defer func() { installClaudeCode, registerWithClaude = oi, or }()
	const dir = `C:\st\a4sx\claude-code-plugin`
	stale := false
	installClaudeCode = func(ccplugin.InstallOptions) (ccplugin.InstallResult, error) {
		return ccplugin.InstallResult{MarketplaceDir: dir, Reinstalled: stale}, nil
	}
	type call struct {
		dir       string
		reinstall bool
		budget    time.Duration
	}
	var calls []call
	for _, tc := range []struct {
		name  string
		ok    bool
		why   string
		stale bool
		want  string
	}{
		{name: "registered", ok: true},
		{name: "stale plugin: reinstalled", ok: true, stale: true},
		{name: "no claude", want: "isn't on this computer's PATH"},
		{name: "claude failed", why: "exit 1", want: "failed (exit 1)"},
	} {
		calls = nil
		stale = tc.stale
		registerWithClaude = func(ctx context.Context, d string, re bool) (bool, bool, string, error) {
			dl, _ := ctx.Deadline()
			calls = append(calls, call{d, re, time.Until(dl)})
			return tc.ok, re && tc.ok, tc.why, nil
		}
		line := CCPlugin{}.Ensure(ccplugin.CellAttachPluginBudget)
		if len(calls) != 1 || calls[0].dir != dir || calls[0].reinstall != tc.stale {
			t.Errorf("%s: RegisterWithClaudeCtx calls %+v", tc.name, calls)
		}
		if len(calls) == 1 && (calls[0].budget <= 14*time.Second || calls[0].budget > 15*time.Second) {
			t.Errorf("%s: budget %v, want 15 s", tc.name, calls[0].budget)
		}
		if (tc.want == "") != (line == "") || !strings.Contains(line, tc.want) {
			t.Errorf("%s: line %q, want %q", tc.name, line, tc.want)
		}
		if (CCPlugin{}).Status() != "installed" || (CCPlugin{}).Reinstalled() != (tc.stale && tc.ok) {
			t.Errorf("%s: status %q reinstalled %v", tc.name, (CCPlugin{}).Status(), (CCPlugin{}).Reinstalled())
		}
	}
	// the files can't be written: nothing is registered, the failure is the line
	calls = nil
	installClaudeCode = func(ccplugin.InstallOptions) (ccplugin.InstallResult, error) {
		return ccplugin.InstallResult{}, errors.New("disk full")
	}
	if line := (CCPlugin{}).Ensure(0); line != "disk full" || len(calls) != 0 || (CCPlugin{}).Status() != "not_installed" {
		t.Fatalf("install failed: line %q calls %v", line, calls)
	}
}

// A `claude` that hangs is given up on when the budget runs out: the attach goes on, the line says why.
func TestCCPluginRegistrationStopsAtTheBudget(t *testing.T) {
	oi, or := installClaudeCode, registerWithClaude
	defer func() { installClaudeCode, registerWithClaude = oi, or }()
	installClaudeCode = func(ccplugin.InstallOptions) (ccplugin.InstallResult, error) {
		return ccplugin.InstallResult{MarketplaceDir: "/st/a4sx/claude-code-plugin"}, nil
	}
	registerWithClaude = func(ctx context.Context, _ string, _ bool) (bool, bool, string, error) {
		<-ctx.Done() // as RegisterWithClaudeCtx: it kills claude's tree and answers once the context ends
		return false, false, "timed out", nil
	}
	t0 := time.Now()
	line := CCPlugin{}.Ensure(300 * time.Millisecond)
	if took := time.Since(t0); took > 3*time.Second {
		t.Fatalf("Ensure took %v with a 300 ms budget", took)
	}
	if !strings.Contains(line, "timed out") {
		t.Fatalf("line %q", line)
	}
}

// The defaults are ccplugin's own (the stubs above are the tests' only).
func TestCCPluginUsesCCPluginsRegistration(t *testing.T) {
	if reflect.ValueOf(realRegisterWithClaude).Pointer() != reflect.ValueOf(ccplugin.RegisterWithClaudeCtxErr).Pointer() ||
		reflect.ValueOf(installClaudeCode).Pointer() != reflect.ValueOf(ccplugin.InstallClaudeCode).Pointer() {
		t.Fatal("CCPlugin doesn't use ccplugin's InstallClaudeCode and RegisterWithClaudeCtxErr")
	}
}

// #3361 (RegisterWithClaudeCtxErr): an interrupt comes with an empty detail; it is checked first, so cell attach
// ends with a blank line and 130 as Python's KeyboardInterrupt, never "claude isn't on this computer's PATH".
func TestCCPluginInterruptIsCheckedBeforeNoClaude(t *testing.T) {
	oi, or, oe := installClaudeCode, registerWithClaude, exitFn
	defer func() { installClaudeCode, registerWithClaude, exitFn = oi, or, oe }()
	installClaudeCode = func(ccplugin.InstallOptions) (ccplugin.InstallResult, error) {
		return ccplugin.InstallResult{MarketplaceDir: "/st/a4sx/claude-code-plugin"}, nil
	}
	registerWithClaude = func(context.Context, string, bool) (bool, bool, string, error) {
		return false, false, "", ccplugin.ErrRegisterInterrupted
	}
	code := -1
	exitFn = func(c int) { code = c }
	line := CCPlugin{}.Ensure(time.Second)
	if code != 130 || strings.Contains(line, "PATH") {
		t.Fatalf("exit %d, line %q", code, line)
	}
}
