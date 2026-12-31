package proxy

import (
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func addrInUseErr() error {
	if runtime.GOOS == "windows" {
		// WSAEADDRINUSE = 10048
		return syscall.Errno(10048)
	}
	return syscall.EADDRINUSE
}

func TestListenLoopbackWithRetrySucceedsImmediately(t *testing.T) {
	calls := 0
	sleeps := 0
	ln, err := listenLoopbackWithRetry("127.0.0.1:0", func(network, addr string) (net.Listener, error) {
		calls++
		if network != "tcp" || addr != "127.0.0.1:0" {
			t.Fatalf("unexpected listen args: %q %q", network, addr)
		}
		return net.Listen(network, addr)
	}, func(time.Duration) { sleeps++ })
	if err != nil {
		t.Fatalf("listenLoopbackWithRetry failed: %v", err)
	}
	defer ln.Close()
	if calls != 1 || sleeps != 0 {
		t.Fatalf("calls=%d sleeps=%d, want 1 and 0", calls, sleeps)
	}
}

func TestListenLoopbackWithRetryTransientAddrInUse(t *testing.T) {
	calls := 0
	var sleeps []time.Duration
	ln, err := listenLoopbackWithRetry("127.0.0.1:0", func(network, addr string) (net.Listener, error) {
		calls++
		if calls < 3 {
			return nil, addrInUseErr()
		}
		return net.Listen(network, addr)
	}, func(d time.Duration) { sleeps = append(sleeps, d) })
	if err != nil {
		t.Fatalf("expected success on 3rd attempt, got %v", err)
	}
	defer ln.Close()
	if calls != 3 || len(sleeps) != 2 {
		t.Fatalf("calls=%d sleeps=%d, want 3 and 2", calls, len(sleeps))
	}
}

func TestListenLoopbackWithRetryExhaustedAndNonRetryable(t *testing.T) {
	calls := 0
	sleeps := 0
	_, err := listenLoopbackWithRetry("127.0.0.1:0", func(string, string) (net.Listener, error) {
		calls++
		return nil, addrInUseErr()
	}, func(time.Duration) { sleeps++ })
	if err == nil || calls != loopbackListenMaxAttempts || sleeps != loopbackListenMaxAttempts-1 {
		t.Fatalf("exhausted: err=%v calls=%d sleeps=%d, want err and %d/%d",
			err, calls, sleeps, loopbackListenMaxAttempts, loopbackListenMaxAttempts-1)
	}

	sentinel := errors.New("permission denied")
	calls = 0
	sleeps = 0
	_, err = listenLoopbackWithRetry("127.0.0.1:0", func(string, string) (net.Listener, error) {
		calls++
		return nil, sentinel
	}, func(time.Duration) { sleeps++ })
	if !errors.Is(err, sentinel) || calls != 1 || sleeps != 0 {
		t.Fatalf("non-retryable: err=%v calls=%d sleeps=%d, want sentinel with 1/0", err, calls, sleeps)
	}
}
