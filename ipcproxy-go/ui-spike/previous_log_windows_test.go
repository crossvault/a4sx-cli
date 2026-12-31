package main

import (
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A log somebody has open can't be renamed: the app starts as before.
func TestLogThatCantBeRenamedDoesntStopTheStart(t *testing.T) {
	l := newTimingLog(filepath.Join(t.TempDir(), "log.txt"))
	l.held = true
	writeLog(t, l.path, "last run")
	writeLog(t, previousLogPath(l.path), "older")
	name, _ := windows.UTF16PtrFromString(l.path)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	l.mark("early line")
	l.begin()
	l.mark("late line")
	if got := readLog(t, l.path); !strings.Contains(got, "early line") || !strings.Contains(got, "late line") {
		t.Errorf("the app's log is %q", got)
	}
	wantLog(t, previousLogPath(l.path), "older")
}
