//go:build windows

package ccpipe

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// fakeInbox serves one connection on a fresh \\.\pipe\LOCAL\cc-msg-<hex> (private DACL, local clients only), the
// way Claude Code's inbox does, and hands back every line it read.
func fakeInbox(t *testing.T) (string, <-chan []string) {
	t.Helper()
	var b [16]byte
	_, _ = rand.Read(b[:])
	path := `\\.\pipe\LOCAL\cc-msg-` + hex.EncodeToString(b[:])
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + me + ")(A;;GA;;;SY)")
	if err != nil {
		t.Fatal(err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, 65536, 65536, 0, sa)
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan []string, 1)
	f := os.NewFile(uintptr(h), path) // the one owner of h: closed once, by f (never CloseHandle as well)
	go func() {
		defer f.Close()
		// ERROR_NO_DATA: Send was quicker, it connected, wrote and closed before this call. What it wrote is still there.
		if err := windows.ConnectNamedPipe(h, nil); err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) &&
			!errors.Is(err, windows.ERROR_NO_DATA) {
			out <- nil
			return
		}
		var lines []string
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			lines = append(lines, sc.Text())
		}
		out <- lines
	}()
	return path, out
}

func lines(t *testing.T, ch <-chan []string) []string {
	select {
	case l := <-ch:
		return l
	case <-time.After(5 * time.Second):
		t.Fatal("the fake inbox read nothing in time")
		return nil
	}
}

func TestSendAuthThenFrame(t *testing.T) {
	path, got := fakeInbox(t)
	tok := strings.Repeat("ab", 16)
	if err := Send(path, os.Getpid(), func() string { return tok }, false, []byte(`{"msgV": 1}`+"\n")); err != nil {
		t.Fatal(err)
	}
	l := lines(t, got)
	if len(l) != 2 || l[0] != strings.TrimSuffix(string(AuthLine(tok)), "\n") || l[1] != `{"msgV": 1}` {
		t.Fatalf("inbox read %q", l)
	}
}

func TestSendWithoutToken(t *testing.T) {
	path, got := fakeInbox(t)
	if err := Send(path, os.Getpid(), func() string { return "" }, false, []byte("x\n")); err != nil {
		t.Fatal(err)
	}
	if l := lines(t, got); len(l) != 1 || l[0] != "x" {
		t.Fatalf("inbox read %q", l)
	}
}

// S-B: needToken and no token: nothing is written, not even the frame.
func TestSendNeedTokenWritesNothingWithoutOne(t *testing.T) {
	path, got := fakeInbox(t)
	if err := Send(path, os.Getpid(), func() string { return "" }, true, []byte("x\n")); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Send: %v, want ErrNoKey", err)
	}
	if l := lines(t, got); len(l) != 0 {
		t.Fatalf("inbox read %q", l)
	}
}

// A pipe served by a process that is not the harness gets nothing: no token, no frame (a squatter).
func TestSendRefusesAServerThatIsNotTheHarness(t *testing.T) {
	path, got := fakeInbox(t)
	asked := false
	err := Send(path, 999999, func() string { asked = true; return strings.Repeat("ab", 16) }, false, []byte("x\n"))
	var se *ErrServer
	if !errors.As(err, &se) || se.Why != "pipe_not_harness" {
		t.Fatalf("Send: %v, want pipe_not_harness", err)
	}
	if asked {
		t.Error("the token was looked up before the server was checked")
	}
	if l := lines(t, got); len(l) != 0 {
		t.Fatalf("a refused server read %q", l)
	}
}

func TestSendNoPipe(t *testing.T) {
	err := Send(`\\.\pipe\LOCAL\cc-msg-00000000000000000000000000000000`, os.Getpid(), func() string { return "" }, false,
		[]byte("x\n"))
	var h *Handed
	if err == nil || errors.As(err, &h) {
		t.Fatalf("Send to no pipe: %v (must fail before anything went out)", err)
	}
}

func TestServerOKReasons(t *testing.T) {
	me, _ := pf.UserSID()
	if w := ServerOK(1, me, errors.New("x"), 1); w != "pipe_server_unknown" {
		t.Error(w)
	}
	if w := ServerOK(os.Getpid(), "S-1-5-18", nil, os.Getpid()); w != "pipe_foreign_user" {
		t.Error(w)
	}
	if w := ServerOK(os.Getpid(), me, nil, os.Getpid()); w != "" {
		t.Error(w)
	}
	if w := ServerOK(os.Getpid(), me, nil, os.Getppid()); w != "" {
		t.Errorf("a server below the harness pid (a .cmd shim) is the harness: %s", w)
	}
}

func TestWriteAllTimesOutWithoutPollerDeadline(t *testing.T) {
	var b [16]byte
	_, _ = rand.Read(b[:])
	path := `\\.\pipe\LOCAL\cc-msg-` + hex.EncodeToString(b[:])
	me, err := pf.UserSID()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + me + ")(A;;GA;;;SY)")
	if err != nil {
		t.Fatal(err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	p, _ := windows.UTF16PtrFromString(path)
	sh, err := windows.CreateNamedPipe(p, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, 64, 64, 0, sa)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(sh)

	// Open synchronously (no FILE_FLAG_OVERLAPPED) so os.File.SetWriteDeadline returns os.ErrNoDeadline.
	ch, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(ch), path)
	defer f.Close()

	origTimeout := WriteTimeout
	WriteTimeout = 100 * time.Millisecond
	t.Cleanup(func() { WriteTimeout = origTimeout })

	if err := f.SetWriteDeadline(time.Now().Add(WriteTimeout)); !errors.Is(err, os.ErrNoDeadline) {
		t.Skipf("handle unexpectedly supports deadlines: %v", err)
	}
	payload := make([]byte, 1<<20)
	if err := writeAll(f, payload); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("writeAll = %v, want os.ErrDeadlineExceeded", err)
	}
}

func TestWriteAllClosedFileReturnsErrClosed(t *testing.T) {
	old := WriteTimeout
	WriteTimeout = 200 * time.Millisecond
	defer func() { WriteTimeout = old }()

	f, err := os.CreateTemp(t.TempDir(), "writeall-closed-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writeAll(f, []byte("x\n")); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("writeAll on closed file: got %v, want os.ErrClosed", err)
	}
}

func TestWriteAllNoDeadlineFallbackWrites(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "writeall-file-*")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	defer f.Close()
	if err := writeAll(f, []byte("hello\n")); err != nil {
		t.Fatalf("writeAll on regular file: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello\n" {
		t.Fatalf("file content = %q, want %q", string(got), "hello\n")
	}
}
