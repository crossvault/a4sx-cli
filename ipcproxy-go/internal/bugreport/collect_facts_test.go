package bugreport

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
)

func TestCollectNeverReadsProtectedFilesAndSkipsSymlinkLogs(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	cfgDir := filepath.Join(root, "cfg")
	if err := os.MkdirAll(filepath.Join(stateDir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Place protected canary files with secret contents; Collect must never open or leak them.
	protected := map[string]string{
		filepath.Join(stateDir, "keys", "cell.key"): "-----BEGIN PRIVATE KEY-----\nCANARY_KEY_SECRET\n",
		filepath.Join(cfgDir, "cells.json"):         `{"secret":"a4sx_mpc_CANARYCELLSJSON123456"}`,
		filepath.Join(cfgDir, "mesh-join.key"):      "a4sx_rt_CANARYJOINKEY1234567890",
		filepath.Join(stateDir, "binding.json"):     `{"token":"a4sx_mcl_CANARYBINDING123456"}`,
		filepath.Join(stateDir, "control.json"):     `{"token":"a4sx_mcc_CANARYCONTROL123456"}`,
	}
	for p, body := range protected {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Create one regular proxy.log and one symlinked proxy.log.
	regLogDir := filepath.Join(stateDir, "agents", "cell-regular", "state")
	symLogDir := filepath.Join(stateDir, "agents", "cell-symlink", "state")
	if err := os.MkdirAll(regLogDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(symLogDir, 0o700); err != nil {
		t.Fatal(err)
	}
	regLog := filepath.Join(regLogDir, "proxy.log")
	if err := os.WriteFile(regLog, []byte(`{"event":"start","ts":"2026-12-26T09:00:00Z"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	targetSecret := filepath.Join(root, "outside.log")
	if err := os.WriteFile(targetSecret, []byte("OUTSIDE_SECRET_LINE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symLog := filepath.Join(symLogDir, "proxy.log")
	symlinkCreated := false
	if err := os.Symlink(targetSecret, symLog); err == nil {
		symlinkCreated = true
	}

	facts, bl, logPaths := Collect(CollectOptions{
		StateDir:   stateDir,
		CfgDir:     cfgDir,
		CLIVersion: "1.2.3",
		LookPath: func(bin string) (string, error) {
			if bin == "claude" || bin == "codex" {
				return "/usr/local/bin/" + bin, nil
			}
			return "", errors.New("not found")
		},
	})
	defer bl.Clear()

	if len(logPaths) != 1 || logPaths[0] != regLog {
		t.Fatalf("expected only regular proxy.log (%q), got %v", regLog, logPaths)
	}
	if !facts.CellsSummary.ByHarness[string(supportbundle.HarnessClaudeCode)].Installed {
		t.Fatalf("expected claude-code installed=true")
	}
	if !facts.CellsSummary.ByHarness[string(supportbundle.HarnessCodex)].Installed {
		t.Fatalf("expected codex installed=true")
	}
	if facts.CellsSummary.ByHarness[string(supportbundle.HarnessGrok)].Installed {
		t.Fatalf("expected grok installed=false")
	}
	if facts.DoctorSummary == nil {
		t.Fatalf("expected non-nil DoctorSummary")
	}
	if facts.DoctorSummary.RelayPreflightClass != supportbundle.ErrNone {
		t.Fatalf("expected default RelayPreflightClass=%q, got %q", supportbundle.ErrNone, facts.DoctorSummary.RelayPreflightClass)
	}
	if symlinkCreated && facts.DoctorSummary.SymlinkWarnings < 1 {
		t.Fatalf("expected SymlinkWarnings >= 1, got %d", facts.DoctorSummary.SymlinkWarnings)
	}

	// Build a full verified support bundle and assert zero canary leakage.
	b, err := supportbundle.Build(supportbundle.Options{
		Now:       time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC),
		Facts:     facts,
		LogPaths:  logPaths,
		Blocklist: bl,
	})
	if err != nil {
		t.Fatalf("supportbundle.Build failed: %v", err)
	}
	if b.Summary.DoctorSummary == nil {
		t.Fatalf("expected DoctorSummary in built summary")
	}
	for name, content := range b.Files {
		text := string(content)
		for _, secret := range []string{
			"CANARY_KEY_SECRET",
			"CANARYCELLSJSON",
			"CANARYJOINKEY",
			"CANARYBINDING",
			"CANARYCONTROL",
			"OUTSIDE_SECRET_LINE",
			"cell-regular",
			"cell-symlink",
		} {
			if strings.Contains(text, secret) {
				t.Fatalf("file %s leaked %q", name, secret)
			}
		}
	}
}

func TestCollectCountsPermWarningsOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits check is Unix-only")
	}
	root := t.TempDir()
	cfgDir := filepath.Join(root, "cfg")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	broadFile := filepath.Join(cfgDir, "broad.txt")
	if err := os.WriteFile(broadFile, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(broadFile, 0o644); err != nil {
		t.Fatal(err)
	}
	facts, bl, _ := Collect(CollectOptions{
		StateDir:   filepath.Join(root, "missing-state"),
		CfgDir:     cfgDir,
		CLIVersion: "1.2.3",
		LookPath:   func(string) (string, error) { return "", errors.New("not found") },
	})
	defer bl.Clear()

	if facts.DoctorSummary == nil || facts.DoctorSummary.PermWarnings < 1 {
		t.Fatalf("expected PermWarnings >= 1, got %+v", facts.DoctorSummary)
	}
}
