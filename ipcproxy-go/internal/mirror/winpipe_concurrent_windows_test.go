//go:build windows

package mirror

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestPipeServerConcurrentSendersNoRetry launches 20 senders at the exact same moment with zero
// open-retry (simulating 1.1.0 senders that do not wait on ERROR_FILE_NOT_FOUND / ERROR_PIPE_BUSY).
// With a pre-created standby pool and replenish-before-handover, every sender must connect and
// deliver its message cleanly.
func TestPipeServerConcurrentSendersNoRetry(t *testing.T) {
	const (
		numSenders = 20
		token      = "concurrent-no-retry-tok"
	)

	srv, err := newPipeServer("")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.close()

	var (
		mu       sync.Mutex
		received = make(map[string]bool, numSenders)
		srvErrs  []error
		srvWG    sync.WaitGroup
	)

	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for i := 0; i < numSenders; i++ {
			c, err := srv.accept()
			if err != nil {
				mu.Lock()
				srvErrs = append(srvErrs, fmt.Errorf("accept %d: %w", i, err))
				mu.Unlock()
				return
			}
			srvWG.Add(1)
			go func(conn *pipeConn) {
				defer srvWG.Done()
				defer conn.close()
				got := authedLine(conn, token, 5*time.Second)
				if got.refused || len(got.line) == 0 {
					mu.Lock()
					srvErrs = append(srvErrs, fmt.Errorf("authedLine refused=%v line=%q", got.refused, string(got.line)))
					mu.Unlock()
					return
				}
				mu.Lock()
				received[string(got.line)] = true
				mu.Unlock()
				_ = conn.write([]byte("{\"ok\":true}\n"))
			}(c)
		}
	}()

	namePtr, err := windows.UTF16PtrFromString(srv.path)
	if err != nil {
		t.Fatal(err)
	}

	var (
		readyWG     sync.WaitGroup
		sendWG      sync.WaitGroup
		start       = make(chan struct{})
		notFoundCnt atomic.Int32
		pipeBusyCnt atomic.Int32
		otherErrCnt atomic.Int32
	)
	readyWG.Add(numSenders)
	sendWG.Add(numSenders)

	for i := 0; i < numSenders; i++ {
		id := i
		go func() {
			defer sendWG.Done()
			readyWG.Done()
			<-start

			// Single CreateFile with NO retry (simulates 1.1.0 sender).
			h, err := windows.CreateFile(
				namePtr,
				windows.GENERIC_READ|windows.GENERIC_WRITE,
				0,
				nil,
				windows.OPEN_EXISTING,
				0,
				0,
			)
			if err != nil {
				switch {
				case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
					notFoundCnt.Add(1)
				case errors.Is(err, errPipeBusy):
					pipeBusyCnt.Add(1)
				default:
					otherErrCnt.Add(1)
				}
				return
			}
			defer windows.CloseHandle(h)

			payload := fmt.Sprintf("{\"type\":\"auth\",\"token\":%q}\n{\"seq\":%d}\n", token, id)
			var written uint32
			if err := windows.WriteFile(h, []byte(payload), &written, nil); err != nil {
				otherErrCnt.Add(1)
				return
			}
			buf := make([]byte, 256)
			for {
				var n uint32
				rerr := windows.ReadFile(h, buf, &n, nil)
				if rerr != nil || n == 0 {
					break
				}
			}
		}()
	}

	readyWG.Wait()
	close(start)
	sendWG.Wait()

	if nf, pb, oe := notFoundCnt.Load(), pipeBusyCnt.Load(), otherErrCnt.Load(); nf != 0 || pb != 0 || oe != 0 {
		mu.Lock()
		gotN := len(received)
		mu.Unlock()
		t.Fatalf("concurrent senders without retry failed: ERROR_FILE_NOT_FOUND=%d ERROR_PIPE_BUSY=%d other=%d (delivered=%d/%d)",
			nf, pb, oe, gotN, numSenders)
	}

	select {
	case <-acceptDone:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for server accept loop")
	}
	srvWG.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(srvErrs) > 0 {
		t.Fatalf("server errors: %v", srvErrs)
	}
	if len(received) != numSenders {
		t.Fatalf("received %d/%d distinct messages", len(received), numSenders)
	}
	for i := 0; i < numSenders; i++ {
		want := fmt.Sprintf("{\"seq\":%d}", i)
		if !received[want] {
			t.Fatalf("missing message %s", want)
		}
	}
}

// TestPipeServerKeepsMultipleListeningInstancesAndClosesAll verifies that newPipeServer pre-creates
// multiple listening instances, accept replenishes before handing over the connected handle, and
// close cleanly releases every pending and standby handle without leaks.
func TestPipeServerKeepsMultipleListeningInstancesAndClosesAll(t *testing.T) {
	srv, err := newPipeServer("")
	if err != nil {
		t.Fatal(err)
	}
	if pipeListenBacklog < 2 || len(srv.spares) != pipeListenBacklog-1 {
		srv.close()
		t.Fatalf("expected %d spares, got %d", pipeListenBacklog-1, len(srv.spares))
	}
	all := append([]windows.Handle{srv.pending}, srv.spares...)
	for i, h := range all {
		var flags, out, in, max uint32
		if err := windows.GetNamedPipeInfo(h, &flags, &out, &in, &max); err != nil {
			srv.close()
			t.Fatalf("handle %d invalid after startup: %v", i, err)
		}
	}

	// Connect one client and verify accept creates a replacement before returning.
	var createdBeforeReturn atomic.Int32
	oldNew := newInstance
	newInstance = func(path string) (windows.Handle, error) {
		createdBeforeReturn.Add(1)
		return oldNew(path)
	}
	defer func() { newInstance = oldNew }()

	client := dialPipe(t, srv.path)
	c, err := srv.accept()
	if err != nil {
		_ = windows.CloseHandle(client)
		srv.close()
		t.Fatalf("accept: %v", err)
	}
	if createdBeforeReturn.Load() != 1 {
		_ = windows.CloseHandle(client)
		c.close()
		srv.close()
		t.Fatalf("expected 1 replacement created before accept returned, got %d", createdBeforeReturn.Load())
	}
	if len(srv.spares) != pipeListenBacklog-1 {
		_ = windows.CloseHandle(client)
		c.close()
		srv.close()
		t.Fatalf("expected %d spares after accept, got %d", pipeListenBacklog-1, len(srv.spares))
	}
	_ = windows.CloseHandle(client)
	c.close()

	// Snapshot all remaining listening handles and verify close() releases all of them cleanly.
	held := append([]windows.Handle{srv.pending}, srv.spares...)
	srv.close()
	srv.close() // idempotent

	for i, h := range held {
		var flags, out, in, max uint32
		if err := windows.GetNamedPipeInfo(h, &flags, &out, &in, &max); err == nil {
			t.Fatalf("handle %d still open after srv.close()", i)
		}
	}
}
