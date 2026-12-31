//go:build darwin && !cgo

package main

import (
	"testing"
	"time"
)

func TestAgainSystemDarwinNoCGOReturnsNil(t *testing.T) {
	if got := againSystem(time.Now()); got != nil {
		t.Fatalf("againSystem without CGO = %v, want nil", got)
	}
}
