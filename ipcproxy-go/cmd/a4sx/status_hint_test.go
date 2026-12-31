package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestStatusCommandGivesAccurateHint(t *testing.T) {
	var out, errBuf bytes.Buffer
	s := cli.Streams{Out: &out, Err: &errBuf}
	rc := run(s, []string{"status"})
	if rc != 2 {
		t.Fatalf("rc = %d, want 2 (stderr: %s)", rc, errBuf.String())
	}
	got := errBuf.String()
	if !strings.Contains(got, "cell status") || !strings.Contains(got, "doctor") {
		t.Fatalf("stderr should suggest cell status or doctor, got: %q", got)
	}
	if strings.Contains(got, "Run it with the Python a4sx") {
		t.Fatalf("stderr must not misdirect to Python a4sx for nonexistent top-level status: %q", got)
	}
}
