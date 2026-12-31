package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseCLIArgsStrict(t *testing.T) {
	badCases := []struct {
		name string
		args []string
	}{
		{"unknown_flag", []string{"--bogus"}},
		{"unknown_short", []string{"-x"}},
		{"positional", []string{"unexpected"}},
		{"bare_a4sx_bin", []string{"--a4sx-bin"}},
		{"a4sx_bin_empty_eq", []string{"--a4sx-bin="}},
		{"a4sx_bin_followed_by_flag", []string{"--a4sx-bin", "--show"}},
		{"bare_snapshot", []string{"--snapshot"}},
		{"snapshot_empty_eq", []string{"--snapshot="}},
		{"snapshot_followed_by_flag", []string{"--snapshot", "--hidden"}},
		{"bare_icon", []string{"--icon"}},
		{"icon_empty_eq", []string{"--icon="}},
		{"bare_relaunch_wait_pid", []string{"--relaunch-wait-pid"}},
		{"relaunch_wait_pid_empty_eq", []string{"--relaunch-wait-pid="}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseCLIArgs(tc.args); err == nil {
				t.Fatalf("parseCLIArgs(%v) succeeded, want error", tc.args)
			}
		})
	}

	for _, helpArgs := range [][]string{{"-h"}, {"--help"}} {
		opts, err := parseCLIArgs(helpArgs)
		if err != nil {
			t.Fatalf("parseCLIArgs(%v) unexpected error: %v", helpArgs, err)
		}
		if !opts.help {
			t.Fatalf("parseCLIArgs(%v): want help=true", helpArgs)
		}
	}

	opts, err := parseCLIArgs([]string{"--hidden", "--signin", "--release-webview", "--a4sx-bin", `C:\bin\a4sx.exe`, "--relaunch-wait-pid=4242"})
	if err != nil {
		t.Fatalf("valid args failed: %v", err)
	}
	if !opts.hidden || !opts.signIn || !opts.releaseWebView || opts.a4sxBin != `C:\bin\a4sx.exe` || opts.waitPID != "4242" {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}

	opts, err = parseCLIArgs([]string{"--snapshot", "out.json"})
	if err != nil || !opts.hasSnapshot || opts.snapshotPath != "out.json" {
		t.Fatalf("snapshot args failed: opts=%+v err=%v", opts, err)
	}
}

func TestHandleCLIArgsHelpExitsZeroToStdout(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		var out, errb bytes.Buffer
		_, code, done := handleCLIArgs([]string{flag}, &out, &errb)
		if !done || code != 0 {
			t.Fatalf("handleCLIArgs(%q): done=%v code=%d, want done=true code=0", flag, done, code)
		}
		if errb.Len() != 0 {
			t.Errorf("handleCLIArgs(%q): unexpected stderr %q", flag, errb.String())
		}
		if !strings.Contains(out.String(), "usage: a4sx-mesh") {
			t.Errorf("handleCLIArgs(%q): stdout missing usage: %q", flag, out.String())
		}
	}
	var out, errb bytes.Buffer
	_, code, done := handleCLIArgs([]string{"--unknown-f1-flag"}, &out, &errb)
	if !done || code != 2 || out.Len() != 0 || !strings.Contains(errb.String(), "unknown argument") {
		t.Fatalf("handleCLIArgs unknown flag: done=%v code=%d out=%q err=%q", done, code, out.String(), errb.String())
	}
}
