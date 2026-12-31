//go:build windows

package mirror

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func dialPipe(t *testing.T, path string) windows.Handle {
	t.Helper()
	name, _ := windows.UTF16PtrFromString(path)
	for i := 0; i < 50; i++ {
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err == nil {
			return h
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("can't open %s", path)
	return 0
}

// #3340 / #3358: a client sends one frame, the server answers on the same instance and closes; the client reads the
// whole reply and then a clean EOF (ERROR_BROKEN_PIPE), never 233 (not connected) before the reply. Without the
// flush before DisconnectNamedPipe the reply is discarded.
func TestPipeOneFrameReplyThenCleanEOF(t *testing.T) {
	srv, err := newPipeServer("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(srv.path, PipePrefix) || len(srv.path) != len(PipePrefix)+32 {
		t.Fatalf("pipe name %q", srv.path)
	}
	reply := strings.Repeat("r", 3*pipeBuf) + "\n" // bigger than the pipe buffer: the flush has to wait for the reader
	served := make(chan error, 1)
	go func() {
		c, err := srv.accept()
		if err != nil {
			served <- err
			return
		}
		got := authedLine(c, "tok", 3*time.Second)
		if string(got.line) != `{"frame":1}` {
			served <- errors.New("frame " + string(got.line))
			c.close()
			return
		}
		served <- c.write([]byte(reply))
		c.close()
	}()
	h := dialPipe(t, srv.path)
	defer windows.CloseHandle(h)
	var n uint32
	if err := windows.WriteFile(h, []byte(`{"type":"auth","token":"tok"}`+"\n"+`{"frame":1}`+"\n"), &n, nil); err != nil {
		t.Fatal(err)
	}
	var got []byte
	buf := make([]byte, 4096)
	var rerr error
	for {
		var k uint32
		rerr = windows.ReadFile(h, buf, &k, nil)
		got = append(got, buf[:k]...)
		if rerr != nil || k == 0 {
			break
		}
		time.Sleep(time.Millisecond) // a slow reader: the server's close must still wait for it
	}
	if err := <-served; err != nil {
		t.Fatalf("server: %v", err)
	}
	_ = windows.CloseHandle(srv.pending) // the next instance accept made (agy round 3)
	if string(got) != reply {
		t.Fatalf("read %d of %d reply bytes, then %v", len(got), len(reply), rerr)
	}
	if rerr != nil && !errors.Is(rerr, windows.ERROR_BROKEN_PIPE) {
		t.Fatalf("not a clean EOF after the reply: %v", rerr)
	}
}

// The pipe is private (this user and SYSTEM only, nothing inherited), and its name can't be taken over: a second
// "first instance" of the same name is refused.
func TestPipeIsPrivateAndNotSquattable(t *testing.T) {
	srv, err := newPipeServer("")
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(srv.pending)
	if _, err := newPipeServer(srv.path); !errors.Is(err, errPipeTaken) {
		t.Fatalf("a second first instance: %v", err)
	}
	owner, aces, nullDACL, err := pf.ReadACLHandle(srv.pending)
	if err != nil || nullDACL {
		t.Fatalf("acl: %v null %v", err, nullDACL)
	}
	me, _ := pf.UserSID()
	_ = owner
	for _, a := range aces {
		if a.SID != me && a.SID != "S-1-5-18" {
			t.Fatalf("an ACE for %s", a.SID)
		}
	}
	if len(aces) == 0 {
		t.Fatal("no ACEs")
	}
	_ = os.Getpid()
}

// A client that came and went before accept fails ConnectNamedPipe; the next instance is
// made while the failed one is still open, so the name is never free for another account to claim.
func TestAFailedConnectMakesTheNextInstanceFirst(t *testing.T) {
	srv, err := newPipeServer("")
	if err != nil {
		t.Fatal(err)
	}
	failed := srv.pending
	_ = windows.CloseHandle(dialPipe(t, srv.path)) // connects and leaves: ConnectNamedPipe answers ERROR_NO_DATA
	var openAtNext []bool
	old := newInstance
	defer func() { newInstance = old }()
	newInstance = func(path string) (windows.Handle, error) {
		var flags, out, in, max uint32
		openAtNext = append(openAtNext, windows.GetNamedPipeInfo(failed, &flags, &out, &in, &max) == nil)
		return old(path)
	}
	got := make(chan *pipeConn, 1)
	go func() {
		c, err := srv.accept()
		if err != nil {
			t.Error(err)
		}
		got <- c
	}()
	h := dialPipe(t, srv.path)
	defer windows.CloseHandle(h)
	c := <-got
	if c != nil {
		_ = windows.CloseHandle(c.h)
	}
	_ = windows.CloseHandle(srv.pending)
	if len(openAtNext) < 2 || !openAtNext[0] {
		t.Fatalf("the failed instance was closed before the next one was made: %v", openAtNext)
	}
}

// When the next instance can't be made, accept fails without closing the instance it
// holds, connected or not: the caller's cleanup removes the record first and the exit closes it after.
func TestAFailedNextInstanceKeepsTheNameHeld(t *testing.T) {
	for _, connected := range []bool{true, false} {
		srv, err := newPipeServer("")
		if err != nil {
			t.Fatal(err)
		}
		held := srv.pending
		var client windows.Handle
		if connected {
			client = dialPipe(t, srv.path) // stays connected: ConnectNamedPipe answers ERROR_PIPE_CONNECTED
		} else {
			_ = windows.CloseHandle(dialPipe(t, srv.path)) // came and went: ERROR_NO_DATA
		}
		old := newInstance
		newInstance = func(string) (windows.Handle, error) { return windows.InvalidHandle, errors.New("no instance") }
		c, err := srv.accept()
		newInstance = old
		if err == nil || c != nil {
			t.Fatalf("connected=%v: accept %v %v", connected, c, err)
		}
		var flags, out, in, max uint32
		if srv.pending != held || windows.GetNamedPipeInfo(held, &flags, &out, &in, &max) != nil {
			t.Fatalf("connected=%v: the instance was closed (pending %v, held %v)", connected, srv.pending, held)
		}
		_ = windows.CloseHandle(held)
		if client != 0 {
			_ = windows.CloseHandle(client)
		}
	}
}

// A name somebody else made first is never used: the notice pipe takes another one, and with none free there is an
// error, never a pipe of the stranger's.
func TestNotePipeNeverUsesATakenName(t *testing.T) {
	stranger, err := newPipeServer("")
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(stranger.pending)
	old := pipeName
	defer func() { pipeName = old }()
	asked := 0
	pipeName = func() string {
		if asked++; asked == 1 {
			return stranger.path
		}
		return old()
	}
	path, drain, err := NotePipe()
	if err != nil || drain == nil || path == stranger.path || asked != 2 {
		t.Fatalf("one taken name: %q, %v, asked %d times", path, err, asked)
	}
	asked, pipeName = 0, func() string { asked++; return stranger.path }
	if path, drain, err := NotePipe(); err == nil || path != "" || drain != nil || asked != 8 {
		t.Fatalf("every name taken: %q, %v, asked %d times", path, err, asked)
	}
}

// Nothing a client writes is read or kept: a silent client and one that writes more than the buffer hold up nobody.
func TestNotePipeIsNotHeldUp(t *testing.T) {
	path, drain, err := NotePipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = drain() }()
	silent := dialPipe(t, path)
	defer windows.CloseHandle(silent)
	done := make(chan uint32, 1)
	go func() {
		h := dialPipe(t, path)
		defer windows.CloseHandle(h)
		var n uint32
		_ = windows.WriteFile(h, make([]byte, 4<<20), &n, nil)
		done <- n
	}()
	select {
	case n := <-done:
		if n > 4*pipeBuf {
			t.Fatalf("%d bytes were taken", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a client that writes a lot is held")
	}
	_ = windows.CloseHandle(dialPipe(t, path)) // the next one still gets in
}
