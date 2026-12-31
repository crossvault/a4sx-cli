package meshcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestTwoRulesFilesAreSaidOnceToAPerson(t *testing.T) {
	h, reads := t.TempDir(), false
	makePrivateTestDir(t, h)
	old := someoneReads
	someoneReads = func() bool { return reads }
	defer func() { someoneReads = old }()
	for _, k := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(k, h)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(h, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(h, "elsewhere"))
	second := filepath.Join(h, "elsewhere", "a4sx", "mesh", "isl-x", "flows.json")
	say := func() string {
		var e bytes.Buffer
		SayTwoRulesFiles(cli.Streams{Out: &e, Err: &e}, "isl-x")
		return e.String()
	}
	reads = true
	if got := say(); got != "" {
		t.Fatalf("no second file: %q", got)
	}
	if err := os.MkdirAll(filepath.Dir(second), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte(`{"version":1,"flows":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	reads = true
	for _, bad := range []string{"{", `{"version":1}`} { // each time, not once
		if err := os.WriteFile(second, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if got := say(); !strings.Contains(got, "The other rules file can't be used: ") || !strings.Contains(got, "elsewhere") ||
				strings.Contains(got, "two rules files") {
				t.Fatalf("%s: %q", bad, got)
			}
		}
	}
	if err := os.WriteFile(second, []byte(`{"version":1,"flows":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	reads = false
	if got := say(); got != "" {
		t.Fatalf("nobody reads it: %q", got)
	}
	reads = true
	if got := say(); !strings.Contains(got, "You have two rules files. a4sx uses this one: ") || !strings.Contains(got, "elsewhere") ||
		strings.Contains(got, "mesh allow") { // this a4sx has no such command
		t.Fatalf("a person's start: %q", got)
	}
	if got := say(); got != "" {
		t.Fatalf("said twice: %q", got)
	}
}

func TestAPlaceThatCantHoldARulesFileIsNamedAtTheStart(t *testing.T) {
	h, old := t.TempDir(), someoneReads
	someoneReads = func() bool { return true }
	defer func() { someoneReads = old }()
	for _, k := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(k, h)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(h, "state"))
	file := filepath.Join(h, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", file)
	var e bytes.Buffer
	SayTwoRulesFiles(cli.Streams{Out: &e, Err: &e}, "isl-x")
	link := filepath.Join(h, "link")
	if err := os.Symlink(filepath.Join(h, "not mounted"), link); err == nil { // (Windows may not let us)
		t.Setenv("XDG_CONFIG_HOME", link)
		var l bytes.Buffer
		if SayTwoRulesFiles(cli.Streams{Out: &l, Err: &l}, "isl-x"); !strings.Contains(l.String(), "can't be used") {
			t.Fatalf("a link that leads nowhere: %q", l.String())
		}
	}
	if !strings.Contains(e.String(), "can't be used") {
		t.Fatalf("%q", e.String())
	}
}
