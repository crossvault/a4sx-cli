package proxy

// The same cases as tests/test_ipc_proxy_unread_presence.py: a record that can't be read just now, and which session of a
// claude-attach cell counts as running.

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// boundSession: pid is this cell's one bound session; no inbox can be used now (its mode isn't known).
func (f *pipeFixture) boundSession(t *testing.T, pid int) (record string, s pinnedHarness) {
	t.Helper()
	s = pinnedHarness{pid, startOf(t, pid)}
	f.bound(t, boundOpts{pid: pid, start: s.start})
	return filepath.Join(f.sess, strconv.Itoa(pid)+".json"), s
}

func (f *pipeFixture) now() *pinnedHarness { return f.p.sessionNow(f.p.attachRecord()) }

func (f *pipeFixture) seenLast(s *pinnedHarness) {
	f.p.presenceMu.Lock()
	f.p.sessionLast = s
	f.p.presenceMu.Unlock()
}

func TestAnEndedSessionDoesntCountAsRunningWhileTheNewestRecordCantBeRead(t *testing.T) {
	for _, seenLast := range []bool{false, true} {
		f := newPipeFixture(t)
		f.p.conf["harness"] = AttachHarness
		pid, end := endingChild(t)
		_, first := f.boundSession(t, pid)
		if got := f.now(); got == nil || *got != first {
			t.Fatalf("it runs, though no inbox can be used: %v", got)
		}
		if seenLast {
			f.seenLast(&first)
		}
		end()
		path, newest := f.boundSession(t, os.Getpid())
		release := holdFile(t, path)
		for i := 0; i < 2; i++ {
			if got := f.now(); got != nil {
				t.Fatalf("seen last %v: %v counts as running, it ended", seenLast, got)
			}
		}
		release()
		if got := f.now(); got == nil || *got != newest {
			t.Fatalf("readable again: %v", got)
		}
	}
}

func TestASessionThatRunsStillCountsWhileItsRecordCantBeRead(t *testing.T) {
	f := newPipeFixture(t)
	f.p.conf["harness"] = AttachHarness
	path, me := f.boundSession(t, os.Getpid())
	f.seenLast(&me)
	release := holdFile(t, path)
	got := f.now()
	release()
	if got == nil || *got != me {
		t.Fatalf("%v", got)
	}
}

func TestASessionThatEndsDuringTheLookDoesntCount(t *testing.T) {
	f := newPipeFixture(t)
	f.p.conf["harness"] = AttachHarness
	pid, end := endingChild(t)
	path, first := f.boundSession(t, pid)
	if got := f.now(); got == nil || *got != first {
		t.Fatalf("%v", got)
	}
	f.seenLast(&first)
	f.p.recMu.Lock()
	f.p.recCache = map[string]recCached{}
	f.p.recMu.Unlock()
	release := holdFile(t, path)
	h := f.p.attachRecord()
	end()
	got := f.p.sessionNow(h)
	release()
	if h != nil || got != nil {
		t.Fatalf("harness %v, session %v", h, got)
	}
}

// Broken content says "none" (it isn't unread), but it isn't kept either: the whole one may come behind that stat.
func TestARecordThatWasHalfWrittenIsReadAgainBehindTheSameStat(t *testing.T) {
	p, _ := unreadProxy(t)
	path, at := filepath.Join(p.sessions, "1.json"), time.Now().Add(-10*time.Second)
	whole := `{"pid": 1, "cwd": "/x", "name": "bob"}`
	put(t, path, whole[:len(whole)-1]+" ", at, false)
	if r, unread := p.readRecord(path); r != nil || unread {
		t.Fatalf("broken: %v, unread %v", r, unread)
	}
	put(t, path, whole, at, false)
	if r, _ := p.readRecord(path); r == nil {
		t.Fatal("the broken content was kept")
	}
}
