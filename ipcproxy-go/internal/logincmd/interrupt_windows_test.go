//go:build windows

package logincmd

import "testing"

func sendSignal(t *testing.T, _ string) { t.Skip("no signal to oneself on Windows") }
