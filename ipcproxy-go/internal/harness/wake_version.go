package harness

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const wakeVersionProbeTimeout = 15 * time.Second

var wakeSemverRe = regexp.MustCompile(`\b(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\b`)

// ParseWakeBinaryVersion extracts the first semver-like version token (e.g. "1.0.104", "0.180.0")
// from `--version` command output, stripping an optional leading "v".
func ParseWakeBinaryVersion(raw string) string {
	m := wakeSemverRe.FindStringSubmatch(raw)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimPrefix(strings.TrimSpace(m[1]), "v")
}

// ProbeBinaryVersion runs `<binPath> --version` on every call (no cache, because shim launchers
// such as volta, asdf, or mise can keep the same file size and mtime when the underlying binary changes).
// Returns "" on missing/relative/unreadable binary or failed probe.
func ProbeBinaryVersion(ctx context.Context, binPath string, env []string) string {
	binPath = strings.TrimSpace(binPath)
	if binPath == "" || !filepath.IsAbs(binPath) {
		return ""
	}
	abs := filepath.Clean(binPath)
	fi, err := os.Stat(abs)
	if err != nil || fi.IsDir() {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pctx, cancel := context.WithTimeout(ctx, wakeVersionProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(pctx, abs, "--version")
	if len(env) > 0 {
		cmd.Env = env
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return ""
	}
	return ParseWakeBinaryVersion(out.String())
}
