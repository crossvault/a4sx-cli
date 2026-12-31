//go:build windows

package ccpipe

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// WriteTimeout bounds one write to the inbox pipe: a server that stops reading never holds a delivery forever.
var WriteTimeout = 3 * time.Second

// ServerOK is Proxy._pipe_server_ok: the process serving the pipe runs as us and is the harness `harnessPid` (or a
// process below it, for a .cmd shim). Anyone can create a pipe name first; nothing is sent to a squatter. "" or the
// refusal reason (pipe_server_unknown, pipe_foreign_user, pipe_not_harness).
func ServerOK(pid int, sid string, err error, harnessPid int) string {
	if err != nil {
		return "pipe_server_unknown"
	}
	me, merr := pf.UserSID()
	if merr != nil || sid != me {
		return "pipe_foreign_user"
	}
	if pid != harnessPid && !pf.IsSelfOrDescendant(pid, harnessPid) {
		return "pipe_not_harness"
	}
	return ""
}

// Send is _deliver_pipe's write: open the inbox pipe `path`, check its server (ServerOK against harnessPid) BEFORE
// the token or the frame go out, then the auth line when token() gives one, then `line` (one frame with its "\n").
// With needToken, no token is ErrNoKey before anything is written. Errors: *ErrServer and ErrNoKey (nothing was
// sent), *Handed (the frame had started going out: it may be there), or the open's error (nothing was sent).
func Send(path string, harnessPid int, token func() string, needToken bool, line []byte) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path) // overlapped handle: os.File writes honour deadlines
	defer f.Close()
	pid, sid, serr := pf.PipeServer(h)
	if why := ServerOK(pid, sid, serr, harnessPid); why != "" {
		return &ErrServer{why}
	}
	tok := token()
	if tok == "" && needToken {
		return ErrNoKey
	}
	if tok != "" {
		if err := writeAll(f, AuthLine(tok)); err != nil {
			return err // the auth line only: no message went out
		}
	}
	if err := writeAll(f, line); err != nil {
		return &Handed{err}
	}
	return nil
}

func writeAll(f *os.File, b []byte) error {
	if err := f.SetWriteDeadline(time.Now().Add(WriteTimeout)); err != nil {
		if errors.Is(err, os.ErrNoDeadline) {
			return writeNoDeadline(f, b)
		}
		// os.File.SetWriteDeadline returns internal/poll.ErrFileClosing ("use of closed file")
		// directly without wrapping it as os.ErrClosed (unlike os.File.Write).
		if errors.Is(err, os.ErrClosed) || err.Error() == "use of closed file" {
			if f != nil {
				return &os.PathError{Op: "write", Path: f.Name(), Err: os.ErrClosed}
			}
			return os.ErrClosed
		}
		return err
	}
	_, err := f.Write(b)
	return err
}

// writeNoDeadline: a handle the runtime poller didn't take (no deadline support): the write runs in its own
// goroutine and the handle's I/O is cancelled after WriteTimeout.
func writeNoDeadline(f *os.File, b []byte) error {
	done := make(chan error, 1)
	go func() { _, err := f.Write(b); done <- err }()
	timer := time.NewTimer(WriteTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		_ = windows.CancelIoEx(windows.Handle(f.Fd()), nil)
		<-done
		return os.ErrDeadlineExceeded
	}
}
