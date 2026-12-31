package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

func TestF1WatchdogHelpExitsZeroWithCleanUsage(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		t.Run(flag, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "watchdog.log")
			var out bytes.Buffer
			prevOut := watchdogStdout
			watchdogStdout = &out
			defer func() { watchdogStdout = prevOut }()

			rc := runWatchdog([]string{flag}, logPath, orchestrator.HostRunOptions{})
			if rc != 0 {
				t.Fatalf("a4sx-watchdog %s: rc = %d, want 0", flag, rc)
			}
			got := out.String()
			if !strings.Contains(got, "usage: a4sx-watchdog") {
				t.Errorf("a4sx-watchdog %s: stdout = %q, want usage line", flag, got)
			}
			lines := strings.Split(strings.TrimSpace(got), "\n")
			if len(lines) != 2 {
				t.Errorf("a4sx-watchdog %s: want clean 2-line usage, got %d lines:\n%s", flag, len(lines), got)
			}
			if _, err := os.Stat(logPath); err == nil {
				t.Errorf("a4sx-watchdog %s must not create watchdog.log", flag)
			}
		})
	}
}
