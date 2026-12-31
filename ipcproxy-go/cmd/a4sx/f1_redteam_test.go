package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestF1RedteamNotInBuildOmitsInternalCommands(t *testing.T) {
	isolateMain(t)
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"frobnicate"})
	if rc != 2 {
		t.Fatalf("rc = %d, want 2 (err=%q)", rc, errb.String())
	}
	got := errb.String()
	for _, hidden := range []string{"__version-plain", "__watchdog-sha256"} {
		if strings.Contains(got, hidden) {
			t.Errorf("unknown-command error leaked internal command %q:\n%s", hidden, got)
		}
	}
}

func TestF1RedteamDoctorRejectsEmptyPathArg(t *testing.T) {
	isolateMain(t)
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor", ""})
	if rc != 2 {
		t.Fatalf("a4sx doctor \"\": rc = %d, want 2 (out=%q err=%q)", rc, out.String(), errb.String())
	}
}

func TestF1RedteamDoctorDoesNotFallBackToCWDWhenHomeUnset(t *testing.T) {
	isolateMain(t)
	for _, k := range []string{"HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "LOCALAPPDATA"} {
		t.Setenv(k, "")
	}
	roots := doctorTreeRoots()
	if len(roots) != 0 {
		t.Fatalf("doctorTreeRoots() with unset HOME = %v, want empty (must not fall back to CWD)", roots)
	}
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"doctor"})
	if rc == 0 {
		t.Fatalf("a4sx doctor with unset HOME returned rc=0 (out=%q err=%q), want non-zero", out.String(), errb.String())
	}
}

func TestF1RedteamDocsRejectsEmptyTopicArg(t *testing.T) {
	isolateMain(t)
	var out, errb bytes.Buffer
	rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"docs", ""})
	if rc != 2 {
		t.Fatalf("a4sx docs \"\": rc = %d, want 2 (out=%q err=%q)", rc, out.String(), errb.String())
	}
	out.Reset()
	errb.Reset()
	rc = run(cli.Streams{Out: &out, Err: &errb}, []string{"docs"})
	if rc != 0 {
		t.Fatalf("bare a4sx docs: rc = %d, want 0 (err=%q)", rc, errb.String())
	}
}
