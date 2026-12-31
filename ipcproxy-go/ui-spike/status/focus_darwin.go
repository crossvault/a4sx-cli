//go:build darwin

package status

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"time"
)

const (
	maxDarwinAncestorHops = 8
	darwinOsascriptPath   = "/usr/bin/osascript"
	darwinFocusPerCall    = 1500 * time.Millisecond
	darwinFocusTotal      = 3500 * time.Millisecond
	maxDarwinStderrBytes  = 1024
)

type limitedStderrBuffer struct {
	buf bytes.Buffer
}

func (b *limitedStderrBuffer) Write(p []byte) (int, error) {
	rem := maxDarwinStderrBytes - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func runDarwinOsascript(ctx context.Context, script string) (stderr string, err error) {
	callCtx, cancel := context.WithTimeout(ctx, darwinFocusPerCall)
	defer cancel()
	var errBuf limitedStderrBuffer
	cmd := exec.CommandContext(callCtx, darwinOsascriptPath, "-e", script)
	cmd.Stdin = nil
	cmd.Stderr = &errBuf
	cmd.WaitDelay = 500 * time.Millisecond
	err = cmd.Run()
	return errBuf.buf.String(), err
}

// focusSessionWindow activates the GUI application owning pid (walking up ancestor PIDs when pid is a
// headless CLI/helper child) or falls back to activating a running allowlisted harness process via
// `/usr/bin/osascript` with strictly validated arguments and bounded timeouts.
// FocusSessionSupported reports whether bringing a session window to the front
// is supported on this operating system.
func FocusSessionSupported() bool {
	return true
}

func focusSessionWindow(pid int, cellName, harness, folder string) error {
	ctx, cancel := context.WithTimeout(context.Background(), darwinFocusTotal)
	defer cancel()

	if pid > 0 {
		seen := map[int]bool{}
		cur := pid
		for hop := 0; hop < maxDarwinAncestorHops && cur > 1; hop++ {
			if seen[cur] {
				break
			}
			seen[cur] = true
			if script, err := buildMacFocusPIDScript(cur); err == nil {
				stderr, runErr := runDarwinOsascript(ctx, script)
				if runErr == nil {
					return nil
				}
				if isDarwinAutomationDenied(stderr) {
					return errors.New(TextMacAutomationDenied)
				}
			}
			if ctx.Err() != nil {
				return errors.New(TextTookTooLong)
			}
			parent := macProcPPid(cur)
			if parent <= 1 || parent == cur {
				break
			}
			cur = parent
		}
	}

	for _, appName := range darwinHarnessProcessNames(harness) {
		if ctx.Err() != nil {
			return errors.New(TextTookTooLong)
		}
		script, err := buildMacFocusAppScript(appName)
		if err != nil {
			continue
		}
		stderr, runErr := runDarwinOsascript(ctx, script)
		if runErr == nil {
			return nil
		}
		if isDarwinAutomationDenied(stderr) {
			return errors.New(TextMacAutomationDenied)
		}
	}

	return errors.New(TextNoOpenWindowForSession)
}
