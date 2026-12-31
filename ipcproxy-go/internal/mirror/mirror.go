// Package mirror is one mirror process (`a4sx-ipc-proxy mirror NAME SESSIONS SOCKDIR SID`, spec.md A §3.5-3.7):
// one native peer record + socket in the harness's overlay, so Claude Code sees a remote session as a local one.
// It reports every connection on stdout (one JSON line each), takes deliveries to make on stdin (Claude Code
// sends its hold receipt only to the process that delivered the message), and exits on stdin EOF or SIGTERM.
// The Go proxy re-executes itself for each mirror (no zygote: Go cannot fork without exec).
package mirror

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	MaxLine   = 1 << 20
	ConnMax   = 16              // MIRROR_CONN_MAX
	SlotWait  = 5 * time.Second // MIRROR_SLOT_WAIT_S
	deliverN  = 8
	readLimit = 3 * time.Second
)

// acquireDeliverySlot tries to reserve a delivery slot within wait without leaking a timer on the fast path.
func acquireDeliverySlot(deliveries chan<- struct{}, wait time.Duration) bool {
	select {
	case deliveries <- struct{}{}:
		return true
	default:
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case deliveries <- struct{}{}:
		return true
	case <-timer.C:
		return false
	}
}

// ParentEnv names the proxy's pid for a mirror (it exits if its parent is already someone else).
const ParentEnv = "A4SX_IPC_PARENT_PID"

// Main runs one mirror; it never returns.
func Main(name, sessions, sockdir, sid string) {
	pf.DieWithParent(os.Getenv(ParentEnv))
	pid := os.Getpid()
	if sid == "" {
		sid = ccproto.UUID4()
	}
	if runtime.GOOS == "windows" { // a named pipe, its .key and a record as Claude Code writes them there
		mainWindows(name, sessions, sid)
		return
	}
	recPath := filepath.Join(sessions, strconv.Itoa(pid)+".json")
	now := time.Now().UnixMilli()
	_ = pf.MkdirAllPrivate(sockdir)
	sockPath := filepath.Join(sockdir, strconv.Itoa(pid)+".sock")
	old := pf.Umask(0o077)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	pf.Umask(old)
	if err != nil {
		os.Exit(1)
	}
	ln.SetUnlinkOnClose(false)
	var sockIno uint64
	if fi, err := os.Stat(sockPath); err == nil {
		sockIno = pf.InoAt(sockPath, fi)
	}
	start, _ := pf.ProcStart(pid)
	rec := pyjson.Obj{{"pid", pid}, {"sessionId", sid}, {"cwd", ccproto.MirrorCwd + "/" + name}, {"startedAt", now},
		{"procStart", start}, {"version", ccproto.CCRecordVersion}, {"peerProtocol", 1}, {"peerFeatures", []any{}},
		{"kind", "interactive"}, {"entrypoint", "cli"}, {"messagingSocketPath", sockPath}, {"name", name},
		{"nameSource", "user"}, {"nameSince", now}, {"updatedAt", now}, {"status", "idle"}, {"statusUpdatedAt", now}}
	recIno, err := fsx.AtomicJSON(recPath, pyjson.Dumps(rec))
	if err != nil {
		fsx.UnlinkIfIno(sockPath, sockIno)
		os.Exit(1)
	}
	var outMu sync.Mutex
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			fsx.UnlinkIfIno(recPath, recIno)
			fsx.UnlinkIfIno(sockPath, sockIno)
			os.Exit(0)
		})
	}
	out := bufio.NewWriter(os.Stdout)
	report := func(obj pyjson.Obj) {
		outMu.Lock()
		defer outMu.Unlock()
		if _, err := out.WriteString(pyjson.Dumps(obj) + "\n"); err != nil {
			cleanup()
		}
		if err := out.Flush(); err != nil {
			cleanup()
		}
	}
	sigs := make(chan os.Signal, 1)
	pf.NotifyStop(sigs)
	go func() {
		<-sigs
		cleanup()
	}()
	slots := make(chan struct{}, ConnMax)
	deliveries := make(chan struct{}, deliverN)
	var serveWg sync.WaitGroup
	var draining atomic.Bool
	acceptDone := make(chan struct{})

	serve := func(c *net.UnixConn) {
		defer serveWg.Done()
		defer func() { <-slots }()
		defer c.Close()
		pp, _, err := pf.PeerCred(c)
		if err != nil {
			return
		}
		line, ok, err := ReadLine(c, readLimit, false)
		if err == nil && ok && len(line) > 0 { // empty connects are liveness probes from ListAgents
			report(pyjson.Obj{{"peer_pid", pp}, {"data", decodeReplace(line)}})
		}
	}
	deliver := func(rid int64, path, line string) {
		defer func() { <-deliveries }()
		err := ccproto.InboxSend(path, []byte(line+"\n"), 3*time.Second)
		var handed *ccproto.InboxHanded
		switch {
		case err == nil:
			report(pyjson.Obj{{"rid", rid}, {"ok", true}})
		case errors.As(err, &handed):
			report(pyjson.Obj{{"rid", rid}, {"ok", false}, {"err", pf.PyErrName(handed.Err)}, {"sent", true}})
		default:
			report(pyjson.Obj{{"rid", rid}, {"ok", false}, {"err", pf.PyErrName(err)}})
		}
	}
	report(pyjson.Obj{{"ready", true}, {"pid", pid}, {"sock", sockPath}, {"deliver", true}})

	go func() { // the control channel: deliveries to make, one JSON line each; EOF ends the mirror
		r := bufio.NewReaderSize(os.Stdin, 65536)
		var pending []byte
		buf := make([]byte, 65536)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				pending = append(pending, buf[:n]...)
				for {
					i := indexNL(pending)
					if i < 0 {
						break
					}
					raw := pending[:i]
					pending = pending[i+1:]
					req, ok := pyjson.LoadsObject(raw)
					if !ok || req["op"] != "deliver" {
						continue
					}
					rid, ok1 := pyjson.Int(req["rid"])
					path, ok2 := pyjson.Str(req["path"])
					line, ok3 := pyjson.Str(req["line"])
					if !ok1 || !ok2 || !ok3 {
						continue
					}
					if !acquireDeliverySlot(deliveries, SlotWait) {
						report(pyjson.Obj{{"rid", rid}, {"ok", false}, {"err", "busy"}})
						continue
					}
					go deliver(rid, path, line)
				}
				if len(pending) > 2*MaxLine { // never a line this long from the proxy
					pending = nil
				}
			}
			if err != nil {
				// N1: graceful EOF from proxy: stop advertising first, let accept loop drain queued connections
				// until deadline expires, then wait for all accepted serve goroutines to report before exiting.
				fsx.UnlinkIfIno(recPath, recIno)
				fsx.UnlinkIfIno(sockPath, sockIno)
				draining.Store(true)
				_ = ln.SetDeadline(time.Now().Add(30 * time.Millisecond))
				select {
				case <-acceptDone:
				case <-time.After(200 * time.Millisecond):
				}
				done := make(chan struct{})
				go func() {
					serveWg.Wait()
					close(done)
				}()
				select {
				case <-done:
				case <-time.After(500 * time.Millisecond):
				}
				cleanup()
				return
			}
		}
	}()
	for {
		c, err := ln.AcceptUnix()
		if err != nil { // a mirror that can't accept ends (its records go); the proxy logs mirror_lost and respawns it
			if draining.Load() {
				close(acceptDone)
				select {}
			}
			cleanup()
		}
		select {
		case slots <- struct{}{}: // at most ConnMax connections in flight
			serveWg.Add(1)
			go serve(c)
		default:
			c.Close()
		}
	}
}

func indexNL(b []byte) int {
	for i, c := range b {
		if c == '\n' {
			return i
		}
	}
	return -1
}

// ReadLine is read_line: one line (empty on EOF; what came before a timeout counts as the line), ok false when it
// is longer than MaxLine. exact reads byte by byte so nothing after the newline is consumed.
//
// err is a read error other than the timeout and EOF (Python's read_line raises it: the caller drops the
// connection, or reports it).
func ReadLine(c net.Conn, timeout time.Duration, exact bool) ([]byte, bool, error) {
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	defer c.SetReadDeadline(time.Time{})
	var buf []byte
	n := 65536
	if exact {
		n = 1
	}
	chunk := make([]byte, n)
	for indexNL(buf) < 0 && len(buf) <= MaxLine {
		k, err := c.Read(chunk)
		buf = append(buf, chunk[:k]...)
		if err != nil {
			var ne net.Error
			if !errors.Is(err, io.EOF) && !(errors.As(err, &ne) && ne.Timeout()) {
				return nil, false, err
			}
			break
		}
		if k == 0 {
			break
		}
	}
	if len(buf) > MaxLine {
		return nil, false, nil
	}
	if i := indexNL(buf); i >= 0 {
		return buf[:i], true, nil
	}
	return buf, true, nil
}

func decodeReplace(b []byte) string { return pyjson.DecodeReplace(b) }
