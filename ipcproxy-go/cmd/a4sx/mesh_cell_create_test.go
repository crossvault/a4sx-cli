package main

import (
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestMeshCellCreateRoutesCleanly(t *testing.T) {
	isolateMain(t)
	var out, errb strings.Builder
	// Missing args should hit mesh cell create's usage error (exit 2), NOT NotInBuild.
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"mesh", "cell", "create"})
	if rc != 2 {
		t.Fatalf("rc=%d, want 2 (out=%q err=%q)", rc, out.String(), errb.String())
	}
	if strings.Contains(errb.String(), "isn't in this a4sx build yet") {
		t.Fatalf("mesh cell create fell into NotInBuild: %q", errb.String())
	}
	if !strings.Contains(errb.String(), "a4sx mesh cell create: error:") {
		t.Fatalf("unexpected stderr: %q", errb.String())
	}
}
