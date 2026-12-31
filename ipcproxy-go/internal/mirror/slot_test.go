package mirror

import (
	"testing"
	"time"
)

func TestAcquireDeliverySlot(t *testing.T) {
	ch := make(chan struct{}, 1)
	if !acquireDeliverySlot(ch, 50*time.Millisecond) {
		t.Fatal("expected immediate acquire on empty slot channel")
	}
	if acquireDeliverySlot(ch, 20*time.Millisecond) {
		t.Fatal("expected timeout on full slot channel")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ch
	}()
	got := acquireDeliverySlot(ch, 5*time.Second)
	<-done
	if !got {
		t.Fatal("expected acquire after slot released")
	}
}
