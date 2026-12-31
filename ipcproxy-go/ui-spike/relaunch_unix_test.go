//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// The stand-in for the app writes its pid and its arguments next to itself, then stays for a while.
func writeRestartStandIn(t *testing.T, exe string) (report string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(exe), 0o700); err != nil {
		t.Fatal(err)
	}
	report = filepath.Join(t.TempDir(), "report")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$$\" \"$@\" > '%s.part'\nmv '%s.part' '%s'\nexec sleep 30\n", report, report, report)
	if err := os.WriteFile(exe, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return report
}

func TestStartDetachedSelfStartsInItsOwnSession(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "stand-in")
	report := writeRestartStandIn(t, exe)
	t.Cleanup(install.AllowProgramInTests(exe))
	args := []string{"--release-webview", "--relaunch-wait-pid", "4242", "with a space"}
	if err := startDetachedSelf(exe, args); err != nil {
		t.Fatal(err)
	}
	var lines []string
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if raw, err := os.ReadFile(report); err == nil {
			lines = strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the stand-in didn't start")
		}
	}
	pid, err := strconv.Atoi(lines[0])
	if err != nil || pid <= 1 {
		t.Fatalf("pid of the stand-in = %q", lines[0])
	}
	t.Cleanup(func() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		_, _ = syscall.Wait4(pid, nil, 0, nil)
	})
	if !reflect.DeepEqual(lines[1:], args) {
		t.Errorf("arguments = %q, want %q", lines[1:], args)
	}
	// Its own session: closing the old app, or the terminal it was started from, doesn't take the new one along.
	sid, err := unix.Getsid(pid)
	if err != nil {
		t.Fatal(err)
	}
	if sid != pid {
		t.Errorf("session of the stand-in = %d, want its own (%d)", sid, pid)
	}
}

func TestStartDetachedSelfReportsAMissingProgram(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "gone")
	t.Cleanup(install.AllowProgramInTests(exe))
	if err := startDetachedSelf(exe, nil); err == nil {
		t.Fatal("no error for a program that doesn't exist")
	}
}

func TestStartDetachedSelfIsBlockedInTests(t *testing.T) {
	blocked := func(what, exe string) {
		t.Helper()
		defer func() {
			if msg := fmt.Sprint(recover()); !strings.Contains(msg, "install test guard") {
				t.Errorf("%s: not blocked (%s)", what, msg)
			}
		}()
		_ = startDetachedSelf(exe, nil)
	}
	blocked("a program nobody named", filepath.Join(t.TempDir(), "none"))
	if runtime.GOOS != "darwin" {
		return
	}
	// A bundle is started by /usr/bin/open, which shows it on the person's screen: naming the program inside isn't enough.
	exe := filepath.Join(t.TempDir(), install.DefaultMacAppDirName, "Contents", "MacOS", install.DefaultMacExecutable)
	writeRestartStandIn(t, exe)
	if err := os.WriteFile(filepath.Join(filepath.Dir(filepath.Dir(exe)), "Info.plist"), []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := buildRelaunchCommand(exe, nil, "darwin"); got != "/usr/bin/open" {
		t.Fatalf("the bundle would be started by %q; this test needs /usr/bin/open", got)
	}
	t.Cleanup(install.AllowProgramInTests(exe))
	blocked("an app bundle", exe)
}

func TestWaitForProcessExitUnix(t *testing.T) {
	t.Run("still running", func(t *testing.T) {
		cmd := spawnHelperSleepProcess(t, 30*time.Second)
		if waitForProcessExit(cmd.Process.Pid, 200*time.Millisecond) {
			t.Fatal("a running process counts as ended")
		}
	})
	t.Run("ends while waiting", func(t *testing.T) {
		cmd := spawnHelperSleepProcess(t, 300*time.Millisecond)
		reaped := make(chan struct{})
		go func() { _ = cmd.Wait(); close(reaped) }() // the old app isn't our child: nothing of it stays behind
		if !waitForProcessExit(cmd.Process.Pid, 20*time.Second) {
			t.Fatal("the end wasn't noticed")
		}
		<-reaped
	})
	t.Run("already ended", func(t *testing.T) {
		cmd := spawnHelperSleepProcess(t, 10*time.Millisecond)
		_ = cmd.Wait()
		start := time.Now()
		if !waitForProcessExit(cmd.Process.Pid, 5*time.Second) || time.Since(start) > 2*time.Second {
			t.Fatalf("an ended process wasn't seen at once (%v)", time.Since(start))
		}
	})
}
