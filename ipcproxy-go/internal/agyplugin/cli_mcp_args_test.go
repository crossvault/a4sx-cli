package agyplugin

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunMCPRejectsUnexpectedPositionalArgs(t *testing.T) {
	cases := [][]string{
		{"mcp", "unexpected"},
		{"mcp", "--attach-dir", t.TempDir(), "extra"},
		{"mcp", "extra", "--attach-dir", t.TempDir()},
	}
	for _, argv := range cases {
		var out, errBuf bytes.Buffer
		rc := Run(argv, strings.NewReader(""), &out, &errBuf)
		if rc != 2 {
			t.Fatalf("Run(%v) = %d, want 2 (out=%q err=%q)", argv, rc, out.String(), errBuf.String())
		}
	}
}
