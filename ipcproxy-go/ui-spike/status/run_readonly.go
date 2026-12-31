package status

import (
	"context"
	"os/exec"
	"time"
)

// RunReadOnly starts bin for a short question ("--version") and returns what it printed: without a console window, with
// a time limit that also holds when a child of bin keeps the output open, and with a limit on the output.
func RunReadOnly(ctx context.Context, timeout time.Duration, maxOutput int, bin string, args ...string) ([]byte, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, args...)
	hideConsole(cmd)
	cmd.WaitDelay = 500 * time.Millisecond
	buf := &limitedBuffer{limit: maxOutput}
	cmd.Stdout = buf
	err := cmd.Run()
	return buf.buf.Bytes(), err
}
