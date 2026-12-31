package main

import (
	"bytes"
	"testing"
	"time"
)

func TestTrayIconCacheHitAndMiss(t *testing.T) {
	resetTrayIconCache()
	t.Cleanup(resetTrayIconCache)

	ok1 := trayIconForPlatform("windows", "ok")
	if len(ok1) == 0 {
		t.Fatal("expected non-empty PNG for windows/ok")
	}
	if got := trayIconRenders.Load(); got != 1 {
		t.Fatalf("after first render, count = %d, want 1", got)
	}

	ok2 := trayIconForPlatform("windows", "ok")
	if !bytes.Equal(ok1, ok2) {
		t.Fatal("cached icon bytes differed from initial render")
	}
	if got := trayIconRenders.Load(); got != 1 {
		t.Fatalf("after cache hit, count = %d, want 1", got)
	}

	warn := trayIconForPlatform("windows", "warn")
	if len(warn) == 0 {
		t.Fatal("expected non-empty PNG for windows/warn")
	}
	if got := trayIconRenders.Load(); got != 2 {
		t.Fatalf("after distinct dot render, count = %d, want 2", got)
	}

	mac := trayIcon(44, "ok")
	if len(mac) == 0 {
		t.Fatal("expected non-empty PNG for 44/ok")
	}
	if got := trayIconRenders.Load(); got != 3 {
		t.Fatalf("after distinct size render, count = %d, want 3", got)
	}
}

func TestHiddenModeIntervals(t *testing.T) {
	if got := feedIntervalForVisible(true); got != time.Second {
		t.Fatalf("feedIntervalForVisible(true) = %v, want 1s", got)
	}
	if got := feedIntervalForVisible(false); got <= feedIntervalForVisible(true) {
		t.Fatalf("feedIntervalForVisible(false) = %v, want slower than active %v", got, feedIntervalForVisible(true))
	}
	if got := trayIntervalForVisible(true); got != 2*time.Second {
		t.Fatalf("trayIntervalForVisible(true) = %v, want 2s", got)
	}
	if got := trayIntervalForVisible(false); got <= trayIntervalForVisible(true) {
		t.Fatalf("trayIntervalForVisible(false) = %v, want slower than active %v", got, trayIntervalForVisible(true))
	}
}

func TestTraySyncNeeded(t *testing.T) {
	if !traySyncNeeded(10, 1, false, 10, 1) {
		t.Fatal("expected initial sync when have=false")
	}
	if traySyncNeeded(10, 1, true, 10, 1) {
		t.Fatal("expected unchanged snapAt and feedRev to skip tray sync")
	}
	if !traySyncNeeded(11, 1, true, 10, 1) {
		t.Fatal("expected changed snapAt to trigger tray sync")
	}
	if !traySyncNeeded(10, 2, true, 10, 1) {
		t.Fatal("expected changed feedRev to trigger tray sync")
	}
}
