//go:build windows

package mirror

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

// The Windows mirror's inbox (ipc_proxy.py's WinPipeServer, WinPipeConn and the _wp_ helpers): a named pipe,
// because Claude Code (Node/libuv) opens every messaging path as a named pipe on Windows and can't reach an AF_UNIX
// socket there.
const (
	pipeAccessDuplex    = 0x3        // Claude Code's client opens read+write
	firstPipeInstance   = 0x00080000 // FILE_FLAG_FIRST_PIPE_INSTANCE: fails if the name already exists
	pipeRejectRemote    = 0x8        // PIPE_REJECT_REMOTE_CLIENTS (byte type, byte read mode, wait: 0)
	pipeInstances       = 255        // PIPE_UNLIMITED_INSTANCES; ConnMax bounds what is served at once
	pipeListenBacklog   = 32         // pre-created listening instances kept ready so concurrent senders never see PIPE_BUSY / NOT_FOUND
	pipeBuf             = 65536
	flushDeadline       = 5 * time.Second // WP_FLUSH_DEADLINE_S
	errPipeBusy         = windows.Errno(231)
	errPipeNotConnected = windows.Errno(233)
	errMoreData         = windows.Errno(234)
	errPipeConnected    = windows.Errno(535)
)

var (
	k32               = windows.NewLazySystemDLL("kernel32.dll")
	procPeekNamedPipe = k32.NewProc("PeekNamedPipe")
	procCancelSyncIo  = k32.NewProc("CancelSynchronousIo")
	errPipeTaken      = errors.New("pipe name in use")
	errTimeout        = errors.New("timed out")
)

// pipeSDDL is win_pipe_sddl: protected, full access for this user and SYSTEM only (no Everyone/Anonymous read as in
// a pipe's default DACL, so no other account can even open it).
func pipeSDDL() (string, error) {
	me, err := pf.UserSID()
	if err != nil {
		return "", err
	}
	return "D:P(A;;GA;;;" + me + ")(A;;GA;;;SY)", nil
}

// pipeName is a var so a test can hand out a name that is taken.
var pipeName = func() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return PipePrefix + hex.EncodeToString(b)
}

// createInstance is _wp_create: one instance of the pipe; the first one with FILE_FLAG_FIRST_PIPE_INSTANCE (a name
// someone else made first is errPipeTaken: no squatting), always the private DACL; remote clients are rejected.
func createInstance(path string, first bool) (windows.Handle, error) {
	sddl, err := pipeSDDL()
	if err != nil {
		return windows.InvalidHandle, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return windows.InvalidHandle, err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	mode := uint32(pipeAccessDuplex)
	if first {
		mode |= firstPipeInstance
	}
	h, err := windows.CreateNamedPipe(name, mode, pipeRejectRemote, pipeInstances, pipeBuf, pipeBuf, 0, sa)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, errPipeBusy) {
			return windows.InvalidHandle, errPipeTaken
		}
		return windows.InvalidHandle, err
	}
	return h, nil
}

// pipeServer is WinPipeServer: a fresh random name, made as its first instance (another name if one is taken),
// backed by a FIFO pool of pre-created listening instances (pending + spares). Each replacement instance is
// opened before the connected handle is handed over (or before a failed handle is closed), so concurrent
// senders never hit a zero-free-instance window.
type pipeServer struct {
	path    string
	pending windows.Handle
	spares  []windows.Handle
}

func newPipeServer(path string) (*pipeServer, error) {
	for i := 0; i < 8; i++ {
		p := path
		if p == "" {
			p = pipeName()
		}
		h, err := createInstance(p, true)
		if errors.Is(err, errPipeTaken) {
			if path != "" {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		spares := make([]windows.Handle, 0, pipeListenBacklog-1)
		for len(spares) < pipeListenBacklog-1 {
			sh, serr := newInstance(p)
			if serr != nil {
				_ = windows.CloseHandle(h)
				for _, eh := range spares {
					_ = windows.CloseHandle(eh)
				}
				return nil, serr
			}
			spares = append(spares, sh)
		}
		return &pipeServer{path: p, pending: h, spares: spares}, nil
	}
	return nil, errors.New("no free pipe name")
}

// newInstance makes the next instance of the server's pipe (tests watch the order of instances and closes).
var newInstance = func(path string) (windows.Handle, error) { return createInstance(path, false) }

// advance rotates the FIFO listening queue: the oldest standby becomes pending and the newly created
// instance nh goes to the back of spares, so clients that connected to earlier standby instances are
// accepted in order without starvation.
func (s *pipeServer) advance(nh windows.Handle) {
	if len(s.spares) == 0 {
		s.pending = nh
		return
	}
	s.pending = s.spares[0]
	copy(s.spares, s.spares[1:])
	s.spares[len(s.spares)-1] = nh
}

// close releases all listening pipe handles (pending and standby spares). Safe to call multiple times.
func (s *pipeServer) close() {
	if s.pending != 0 && s.pending != windows.InvalidHandle {
		_ = windows.CloseHandle(s.pending)
		s.pending = windows.InvalidHandle
	}
	for i, h := range s.spares {
		if h != 0 && h != windows.InvalidHandle {
			_ = windows.CloseHandle(h)
			s.spares[i] = windows.InvalidHandle
		}
	}
	s.spares = nil
}

// accept is WinPipeServer.accept: the next connected client.
func (s *pipeServer) accept() (*pipeConn, error) {
	for {
		h := s.pending
		err := windows.ConnectNamedPipe(h, nil)
		if err != nil && !errors.Is(err, errPipeConnected) {
			// the next instance first, then the failed one closed: the name is never without an instance of
			// ours, so no other local account can claim it in between
			nh, cerr := newInstance(s.path)
			if cerr != nil {
				return nil, cerr // h stays pending (see below)
			}
			_ = windows.CloseHandle(h)
			s.advance(nh)
			continue
		}
		nh, cerr := newInstance(s.path)
		if cerr != nil {
			// h stays open as pending (still the server's, no handle lost: agy round 3): the caller's cleanup
			// removes the session record and key first, and the process exit closes h after, so the name never
			// goes free while the record still points at it
			return nil, cerr
		}
		s.advance(nh)
		return &pipeConn{h: h}, nil
	}
}

// pipeConn is WinPipeConn: one accepted client. A blocking ReadFile can't time out, so readSome polls
// PeekNamedPipe until data, EOF or the deadline.
type pipeConn struct {
	h      windows.Handle
	wrote  bool
	closed bool
}

func (c *pipeConn) clientPID() (int, error) {
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(c.h, &pid); err != nil {
		return 0, err
	}
	return int(pid), nil
}

// available is _wp_available: the bytes waiting; io EOF (0, true) once the client has closed and nothing is left.
func (c *pipeConn) available() (uint32, bool, error) {
	var n uint32
	r, _, e := procPeekNamedPipe.Call(uintptr(c.h), 0, 0, 0, uintptr(unsafe.Pointer(&n)), 0)
	if r == 0 {
		if errors.Is(e, windows.ERROR_BROKEN_PIPE) || errors.Is(e, errPipeNotConnected) {
			return 0, true, nil
		}
		return 0, false, e
	}
	return n, false, nil
}

func (c *pipeConn) readSome(n int, deadline time.Time) ([]byte, error) {
	for {
		avail, eof, err := c.available()
		if err != nil {
			return nil, err
		}
		if eof {
			return nil, nil
		}
		if avail > 0 {
			if int(avail) < n {
				n = int(avail)
			}
			buf := make([]byte, n)
			var got uint32
			err := windows.ReadFile(c.h, buf, &got, nil)
			if err != nil && !errors.Is(err, errMoreData) {
				if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, errPipeNotConnected) {
					return nil, nil
				}
				return nil, err
			}
			return buf[:got], nil
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			return nil, errTimeout
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// write is _wp_write: all of data (a stream pipe: WriteFile may take it in parts); close then flushes it.
func (c *pipeConn) write(data []byte) error {
	c.wrote = true
	for len(data) > 0 {
		k := len(data)
		if k > pipeBuf {
			k = pipeBuf
		}
		var done uint32
		if err := windows.WriteFile(c.h, data[:k], &done, nil); err != nil {
			return fmt.Errorf("client closed: %w", err)
		}
		data = data[done:]
	}
	return nil
}

// close is _wp_close through WinPipeConn.close, as #3358 fixed it (#3340): never DisconnectNamedPipe (a server
// never reuses an instance). DisconnectNamedPipe makes a reading client's ReadFile fail with ERROR_PIPE_NOT_CONNECTED
// (233, which libuv/Bun maps to EPIPE) instead of ERROR_BROKEN_PIPE (109, a clean EOF), and discards what it hasn't
// read. An instance that wrote a reply is flushed first (bounded: a client that never reads can't pin the
// thread), then closed: the client reads the reply and then a clean EOF.
func (c *pipeConn) close() {
	if c.closed {
		return
	}
	c.closed = true
	if c.wrote {
		flushBounded(c.h, flushDeadline)
	}
	_ = windows.CloseHandle(c.h)
}

// flushBounded is _wp_flush: FlushFileBuffers returns once the client has read everything written; after `d` this
// thread's blocked flush is cancelled (CancelSynchronousIo on a real handle of this very thread).
func flushBounded(h windows.Handle, d time.Duration) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var th windows.Handle
	cur := windows.CurrentProcess()
	if err := windows.DuplicateHandle(cur, windows.CurrentThread(), cur, &th, 0, false,
		windows.DUPLICATE_SAME_ACCESS); err != nil {
		return windows.FlushFileBuffers(h) == nil
	}
	var mu sync.Mutex
	done := false
	t := time.AfterFunc(d, func() {
		mu.Lock()
		defer mu.Unlock()
		if !done {
			_, _, _ = procCancelSyncIo.Call(uintptr(th))
		}
	})
	err := windows.FlushFileBuffers(h)
	mu.Lock()
	done = true
	mu.Unlock()
	t.Stop()
	_ = windows.CloseHandle(th)
	return err == nil
}
