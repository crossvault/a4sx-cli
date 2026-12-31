package meshcmd

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestGrantsLoadFileMissingReturnsCleanSingleLineExit(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope.json")
	_, _, err := grantsLoadFile(missing)
	if err == nil {
		t.Fatalf("expected error for missing file %s", missing)
	}
	var out, errBuf bytes.Buffer
	rc := cli.Finish(cli.Streams{Out: &out, Err: &errBuf}, 0, err)
	if rc != 1 {
		t.Fatalf("expected exit 1, got %d (stderr=%q)", rc, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(errBuf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 stderr line, got %d: %q", len(lines), errBuf.String())
	}
	if !strings.Contains(lines[0], "no such file") || !strings.Contains(lines[0], "Nothing was sent.") {
		t.Fatalf("unexpected missing-file message: %q", lines[0])
	}
}

func TestGrantsLoadFileDirectoryReturnsCleanSingleLineExit(t *testing.T) {
	dir := t.TempDir()
	_, _, err := grantsLoadFile(dir)
	if err == nil {
		t.Fatalf("expected error for directory %s", dir)
	}
	var out, errBuf bytes.Buffer
	rc := cli.Finish(cli.Streams{Out: &out, Err: &errBuf}, 0, err)
	if rc != 1 {
		t.Fatalf("expected exit 1, got %d (stderr=%q)", rc, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(errBuf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 stderr line, got %d: %q", len(lines), errBuf.String())
	}
	if !strings.Contains(lines[0], "Nothing was sent.") {
		t.Fatalf("unexpected directory message: %q", lines[0])
	}
}

func TestPolicyEmptyFileFlagReturnsUsageErrorWithoutNetwork(t *testing.T) {
	cases := [][]string{
		{"my-mesh", "--file", ""},
		{"my-mesh", "--file", "   "},
		{"my-mesh", "--test", "--file", ""},
	}
	for _, argv := range cases {
		var out, errBuf bytes.Buffer
		_, err := Policy(cli.Streams{Out: &out, Err: &errBuf}, argv)
		if err == nil {
			t.Fatalf("Policy(%v): expected error for empty --file", argv)
		}
		var ue *cli.UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("Policy(%v): expected *cli.UsageError, got %T: %v", argv, err, err)
		}
		got := ue.Error()
		if strings.Contains(got, "isn't in this a4sx build yet") {
			t.Fatalf("Policy(%v): falsely printed NotInBuild: %q", argv, got)
		}
		if !strings.Contains(got, "--file") || !strings.Contains(got, "expected one argument") {
			t.Fatalf("Policy(%v): unexpected error: %q", argv, got)
		}
	}
}
