package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/orchestrator"
)

func TestW8DBackoffDelayNeverSpinsOrOverflows(t *testing.T) {
	cases := []struct {
		name      string
		failCount int
		initial   time.Duration
		maxDelay  time.Duration
		want      time.Duration
	}{
		{name: "zero_fail_defaults_initial", failCount: 0, initial: 2 * time.Second, maxDelay: 30 * time.Second, want: 2 * time.Second},
		{name: "negative_fail_defaults_initial", failCount: -5, initial: 2 * time.Second, maxDelay: 30 * time.Second, want: 2 * time.Second},
		{name: "first_fail", failCount: 1, initial: 2 * time.Second, maxDelay: 30 * time.Second, want: 2 * time.Second},
		{name: "second_fail_doubles", failCount: 2, initial: 2 * time.Second, maxDelay: 30 * time.Second, want: 4 * time.Second},
		{name: "fifth_fail_capped", failCount: 5, initial: 2 * time.Second, maxDelay: 30 * time.Second, want: 30 * time.Second},
		{name: "huge_fail_capped_no_overflow", failCount: 1_000_000, initial: 2 * time.Second, maxDelay: 30 * time.Second, want: 30 * time.Second},
		{name: "zero_bounds_use_defaults", failCount: 2, initial: 0, maxDelay: 0, want: 2 * orchestrator.DefaultBackoffInitial},
		{name: "max_below_initial_clamped", failCount: 3, initial: 10 * time.Second, maxDelay: 2 * time.Second, want: 10 * time.Second},
		{name: "one_nanosecond_bounds", failCount: 10, initial: time.Nanosecond, maxDelay: time.Nanosecond, want: time.Nanosecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := orchestrator.BackoffDelay(tc.failCount, tc.initial, tc.maxDelay)
			if got != tc.want {
				t.Fatalf("BackoffDelay(%d, %v, %v) = %v, want %v", tc.failCount, tc.initial, tc.maxDelay, got, tc.want)
			}
			if got <= 0 {
				t.Fatalf("BackoffDelay must always be > 0 to avoid tight spin, got %v", got)
			}
		})
	}
}

func TestW8DCrashLoopCapsRestartsAndHonorsCooldown(t *testing.T) {
	now := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	starts := 0

	sup := orchestrator.NewSupervisor(orchestrator.SupervisorConfig{
		Now: func() time.Time { return now },
		Targets: []orchestrator.Target{
			{
				InstanceID:          "ins_w8dcrash01",
				CellName:            "test-cell",
				Harness:             "antigravity",
				Autostart:           true,
				MaxRestartsInWindow: 3,
				Window:              10 * time.Minute,
				Cooldown:            15 * time.Minute,
				BackoffInitial:      2 * time.Second,
				BackoffMax:          10 * time.Second,
			},
		},
		Probe: orchestrator.ProbeFunc(func(context.Context, orchestrator.Target) orchestrator.ProbeResult {
			return orchestrator.ProbeResult{LocalHealthy: false, Err: errors.New("boom")}
		}),
		Starter: orchestrator.StartFunc(func(context.Context, orchestrator.Target) error {
			starts++
			return errors.New("crash_on_start")
		}),
	})

	ctx := context.Background()
	// Attempt 1 at t=0 -> backoff 2s.
	sup.Step(ctx)
	if starts != 1 {
		t.Fatalf("after step 1 starts = %d, want 1", starts)
	}
	// Spinning ticks before 2s must NOT trigger another restart.
	now = now.Add(1 * time.Second)
	sup.Step(ctx)
	if starts != 1 {
		t.Fatalf("tight tick before backoff elapsed restarted early: starts = %d", starts)
	}

	// Attempt 2 at t=2s -> backoff 4s.
	now = now.Add(1 * time.Second)
	sup.Step(ctx)
	if starts != 2 {
		t.Fatalf("after step 2 starts = %d, want 2", starts)
	}

	// Attempt 3 at t=6s -> hits MaxRestartsInWindow=3, trips breaker for 15m cooldown.
	now = now.Add(4 * time.Second)
	sup.Step(ctx)
	if starts != 3 {
		t.Fatalf("after step 3 starts = %d, want 3", starts)
	}
	snap := sup.Snapshot()
	if len(snap.Targets) != 1 || snap.Targets[0].State != orchestrator.StatusTripped {
		t.Fatalf("expected StatusTripped after 3 crashes, got %+v", snap.Targets)
	}

	// During the 15-minute cooldown, repeated ticks must NOT restart.
	for _, dt := range []time.Duration{1 * time.Second, 1 * time.Minute, 13 * time.Minute} {
		now = now.Add(dt)
		sup.Step(ctx)
		if starts != 3 {
			t.Fatalf("restarted during cooldown (after +%v): starts = %d", dt, starts)
		}
	}
}

func TestW8DWatchdogMissingOrCorruptConfigFailsHonestly(t *testing.T) {
	cases := []struct {
		name  string
		argv  func(cfgPath string) []string
		setup func(t *testing.T, cfgPath string) []byte
	}{
		{
			name:  "missing_explicit_config",
			argv:  func(p string) []string { return []string{"--config", p, "--once"} },
			setup: func(_ *testing.T, _ string) []byte { return nil },
		},
		{
			name: "corrupt_json_config",
			argv: func(p string) []string { return []string{"--config", p, "--once"} },
			setup: func(t *testing.T, p string) []byte {
				b := []byte(`{"v":1,"targets":[broken`)
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
				return b
			},
		},
		{
			name: "wrong_version_config",
			argv: func(p string) []string { return []string{"--config", p, "--once"} },
			setup: func(t *testing.T, p string) []byte {
				b := []byte(`{"v":99}`)
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
				return b
			},
		},
		{
			name:  "empty_config_flag",
			argv:  func(_ string) []string { return []string{"--config=", "--once"} },
			setup: func(_ *testing.T, _ string) []byte { return nil },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			cfgPath := filepath.Join(tmp, "host-manifest.json")
			logPath := filepath.Join(tmp, "watchdog.log")
			orig := tc.setup(t, cfgPath)

			rc := runWatchdog(tc.argv(cfgPath), logPath, orchestrator.HostRunOptions{
				LockPath:    filepath.Join(tmp, "orchestrator.lock"),
				JournalPath: filepath.Join(tmp, "update-state.json"),
			})
			if rc == 0 {
				t.Fatalf("expected non-zero exit code for %s, got 0", tc.name)
			}
			if orig != nil {
				after, err := os.ReadFile(cfgPath)
				if err != nil || !bytes.Equal(after, orig) {
					t.Fatalf("corrupt config was modified or wiped (err=%v)", err)
				}
			}
		})
	}
}

func TestW8DWatchdogTrickyUnicodeAndUnwritableLogPath(t *testing.T) {
	for _, seg := range []string{`O'Connor`, `Jörg Müller`, `田中太郎`, `A&B`} {
		t.Run(seg, func(t *testing.T) {
			tmp := filepath.Join(t.TempDir(), seg)
			cfgPath := filepath.Join(tmp, "host-manifest.json")
			logPath := filepath.Join(tmp, "watchdog.log")
			if err := os.MkdirAll(tmp, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfgPath, []byte(`{"v":1}`), 0o600); err != nil {
				t.Fatal(err)
			}
			rc := runWatchdog([]string{"--config", cfgPath, "--once"}, logPath, orchestrator.HostRunOptions{
				LockPath:    filepath.Join(tmp, "orchestrator.lock"),
				JournalPath: filepath.Join(tmp, "update-state.json"),
			})
			if rc != 0 {
				t.Fatalf("runWatchdog failed in %q: rc=%d", seg, rc)
			}
			raw, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatalf("read watchdog.log in %q: %v", seg, err)
			}
			if !strings.Contains(string(raw), "watchdog_exit") {
				t.Fatalf("missing watchdog_exit in %q log:\n%s", seg, raw)
			}
		})
	}

	// Regular file in place of log parent directory must not panic.
	t.Run("log_parent_is_file_no_panic", func(t *testing.T) {
		tmp := t.TempDir()
		blocker := filepath.Join(tmp, "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(tmp, "host-manifest.json")
		if err := os.WriteFile(cfgPath, []byte(`{"v":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		rc := runWatchdog([]string{"--config", cfgPath, "--once"}, filepath.Join(blocker, "watchdog.log"), orchestrator.HostRunOptions{
			LockPath:    filepath.Join(tmp, "orchestrator.lock"),
			JournalPath: filepath.Join(tmp, "update-state.json"),
		})
		if rc != 0 {
			t.Fatalf("expected graceful exit 0 even when log dir is blocked, got %d", rc)
		}
	})
}
