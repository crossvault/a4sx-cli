package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestDocsMeshSummaryUsesHumanReadableMeshCells(t *testing.T) {
	var out, errBuf bytes.Buffer
	rc, err := docsCmd(cli.Streams{Out: &out, Err: &errBuf}, []string{"mesh"})
	if err != nil {
		t.Fatalf("docsCmd mesh error: %v", err)
	}
	if rc != 0 {
		t.Fatalf("docsCmd mesh rc=%d want 0 (err=%q)", rc, errBuf.String())
	}
	got := out.String()
	if !strings.Contains(got, cli.DocsSummaryMesh) {
		t.Fatalf("docs mesh output missing cli.DocsSummaryMesh: %q", got)
	}
	if !strings.Contains(got, "`a4sx mesh cells`") {
		t.Fatalf("docs mesh output missing `a4sx mesh cells`: %q", got)
	}
	if strings.Contains(got, "`a4sx mesh cells --json`") {
		t.Fatalf("docs mesh output still rewrites to stale `--json` form: %q", got)
	}
}
