package harness

import (
	"errors"
	"os"
	"sync/atomic"
	"testing"
)

type countingWriteCloser struct {
	closes atomic.Int32
}

func (c *countingWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (c *countingWriteCloser) Close() error {
	c.closes.Add(1)
	return nil
}

func TestGrokBridgeCloseStdinOnceAndWithoutProcess(t *testing.T) {
	st := &countingWriteCloser{}
	grokSlots <- struct{}{}
	b := &GrokBridge{
		stdin:   st,
		hasSlot: true,
		qsig:    make(chan struct{}, 1),
	}

	// First close must close stdin and free slot even when cmd/Process is nil.
	b.Close()
	if got := st.closes.Load(); got != 1 {
		t.Fatalf("stdin Close count after first Close = %d, want 1", got)
	}
	if len(grokSlots) != 0 {
		t.Fatalf("slot still held after Close: %d", len(grokSlots))
	}

	// Subsequent close must not double-close stdin or touch slots.
	b.close(true)
	if got := st.closes.Load(); got != 1 {
		t.Fatalf("stdin Close count after second Close = %d, want 1", got)
	}
	if len(grokSlots) != 0 {
		t.Fatalf("slot count after second Close = %d, want 0", len(grokSlots))
	}

	// Sending after close must return os.ErrClosed instead of panicking on nil stdin.
	if _, err := b.send("initialize", map[string]any{}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("send after Close err = %v, want os.ErrClosed", err)
	}
}
