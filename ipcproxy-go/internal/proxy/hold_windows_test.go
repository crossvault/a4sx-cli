//go:build windows

package proxy

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

// holdFile makes path unreadable without changing it: a real open handle that shares nothing (a sharing violation).
func holdFile(t *testing.T, path string) (release func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("setup: want a sharing violation, got %v", err)
	}
	return func() { _ = windows.CloseHandle(h) }
}

// junctionAt makes link a junction to target (it needs no rights, unlike a symbolic link; target need not be there).
func junctionAt(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

// linkLoopAt makes path and back junctions to each other.
func linkLoopAt(t *testing.T, path, back string) {
	t.Helper()
	junctionAt(t, path, back)
	junctionAt(t, back, path)
}

func TestAJunctionToAFolderInARecordsPlaceIsBrokenNotUnread(t *testing.T) {
	p, _ := unreadProxy(t)
	path := putRecord(t, p, os.Getpid(), "me")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	junctionAt(t, path, t.TempDir())
	if r, unread := p.readRecord(path); r != nil || unread {
		t.Fatalf("record %v, unread %v", r, unread)
	}
}

// Behind claude.cmd (--harness-pid is the shim) the session is the one record below it. Before one was chosen, another
// live process below it with an unreadable record stops the delivery for as long as that lasts; the log says why.
func TestBehindClaudeCmdAnUnreadableRecordBelowItIsSaidInTheLog(t *testing.T) {
	for _, chosen := range []bool{false, true} {
		p, _ := unreadProxy(t)
		set := recClocked(p)
		p.harnessPid = os.Getpid() // stands for the shim: it has no record of its own
		session, below := unreadChild(t), unreadChild(t)
		putRecord(t, p, session, "any")
		if chosen && pidOf(p.Harness()) != session {
			t.Fatal("the session below the shim isn't found")
		}
		bad := putRecord(t, p, below, "other")
		release := holdFile(t, bad)
		for _, at := range []float64{100, 110, 116, 3600} {
			set(at)
			if h := p.Harness(); chosen && pidOf(h) != session || !chosen && h != nil {
				t.Fatalf("chosen %v, at %v: %v", chosen, at, h)
			}
		}
		release()
		if n := saidUnread(p); chosen && n != 0 || !chosen && n != 1 {
			t.Fatalf("chosen %v: %s", chosen, logOf(p))
		}
		if err := os.Remove(bad); err != nil {
			t.Fatal(err)
		}
		if pidOf(p.Harness()) != session {
			t.Fatal("the session isn't found once the other record is gone")
		}
	}
}
