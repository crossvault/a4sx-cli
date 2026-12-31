//go:build windows

package main

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestStartDetachedWindowsBreakawayAndAccessDeniedFallback(t *testing.T) {
	// 1. Happy path: first attempt uses CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB.
	var seenFlags []uint32
	err := startDetachedWindows(`C:\a4sx\a4sx-mesh.exe`, []string{"--show"}, func(exe string, args []string, flags uint32) error {
		seenFlags = append(seenFlags, flags)
		return nil
	})
	if err != nil {
		t.Fatalf("happy path failed: %v", err)
	}
	if len(seenFlags) != 1 || seenFlags[0] != winDetachedBreakawayFlags {
		t.Fatalf("happy path flags = %#v, want [%#x]", seenFlags, winDetachedBreakawayFlags)
	}
	if seenFlags[0]&windows.CREATE_NEW_PROCESS_GROUP == 0 ||
		seenFlags[0]&windows.DETACHED_PROCESS == 0 ||
		seenFlags[0]&windows.CREATE_BREAKAWAY_FROM_JOB == 0 {
		t.Fatalf("missing required breakaway creation flags: %#x", seenFlags[0])
	}

	// 2. Job object forbids breakaway (ERROR_ACCESS_DENIED): retries ONCE without CREATE_BREAKAWAY_FROM_JOB.
	seenFlags = nil
	err = startDetachedWindows(`C:\a4sx\a4sx-mesh.exe`, []string{"--show"}, func(exe string, args []string, flags uint32) error {
		seenFlags = append(seenFlags, flags)
		if len(seenFlags) == 1 {
			return fmt.Errorf("CreateProcess: %w", windows.ERROR_ACCESS_DENIED)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("fallback on ERROR_ACCESS_DENIED failed: %v", err)
	}
	if len(seenFlags) != 2 {
		t.Fatalf("expected 2 attempts on ERROR_ACCESS_DENIED, got %d (%#v)", len(seenFlags), seenFlags)
	}
	if seenFlags[0] != winDetachedBreakawayFlags {
		t.Fatalf("attempt 1 flags = %#x, want %#x", seenFlags[0], winDetachedBreakawayFlags)
	}
	if seenFlags[1] != winDetachedBaseFlags {
		t.Fatalf("attempt 2 flags = %#x, want %#x (without CREATE_BREAKAWAY_FROM_JOB)", seenFlags[1], winDetachedBaseFlags)
	}
	if seenFlags[1]&windows.CREATE_BREAKAWAY_FROM_JOB != 0 {
		t.Fatalf("fallback attempt must clear CREATE_BREAKAWAY_FROM_JOB: %#x", seenFlags[1])
	}

	// 3. Non-access-denied error does NOT retry.
	seenFlags = nil
	otherErr := errors.New("file not found")
	err = startDetachedWindows(`C:\a4sx\a4sx-mesh.exe`, nil, func(exe string, args []string, flags uint32) error {
		seenFlags = append(seenFlags, flags)
		return otherErr
	})
	if !errors.Is(err, otherErr) {
		t.Fatalf("expected original error, got %v", err)
	}
	if len(seenFlags) != 1 {
		t.Fatalf("non-access-denied error must not retry, got %d attempts", len(seenFlags))
	}
}

func TestWaitForProcessExitWindowsAlreadyExited(t *testing.T) {
	// Spawn a quick helper that exits immediately, wait for it to finish, then confirm waitForProcessExit returns fast.
	cmd := spawnHelperSleepProcess(t, 10*time.Millisecond)
	pid := cmd.Process.Pid
	_ = cmd.Wait()
	start := time.Now()
	if !waitForProcessExit(pid, 5*time.Second) {
		t.Fatalf("expected already-exited pid %d to return true", pid)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("waitForProcessExit took too long for already-exited pid %d: %v", pid, time.Since(start))
	}
}
