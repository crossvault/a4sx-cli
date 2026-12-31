//go:build darwin && cgo

package main

import (
	"errors"
	"testing"
	"time"
)

func TestSessionKeyIsEmptyWhenAnythingIsUnknown(t *testing.T) {
	if got := joinSessionKey("B00T", nil, 100005); got != "B00T/100005" {
		t.Errorf("key %q", got)
	}
	for name, got := range map[string]string{
		"no start number":    joinSessionKey("", nil, 100005),
		"start number error": joinSessionKey("B00T", errors.New("x"), 100005),
		"no desktop":         joinSessionKey("B00T", nil, -1),
		"session zero":       joinSessionKey("B00T", nil, 0),
	} {
		if got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// What macOS answers depends on where the test runs (a build machine has no desktop), so only what must always hold.
func TestSessionReadsAreSteady(t *testing.T) {
	if a, b := sessionKey(), sessionKey(); a != b {
		t.Errorf("the key changed: %q, %q", a, b)
	}
	at, ok := signedInAt()
	if ok && at.After(time.Now()) {
		t.Errorf("signed in at %v", at)
	}
	t.Logf("key %q, away %v, signed in %v %v", sessionKey(), sessionAway(), at, ok)
}
