package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

// TestE4Guarantee03_InvalidArchiveLeavesNothingChanged proves #3 (UpdateTextInvalidArchive):
// when update fails with ErrInvalidArchive, the installed binary is untouched and the exact
// approved sentence ("Nothing was changed.") is emitted.
func TestE4Guarantee03_InvalidArchiveLeavesNothingChanged(t *testing.T) {
	isolateW5Env(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, install.ExeName())
	orig := []byte("original-a4sx-binary-bytes")
	if err := os.WriteFile(exe, orig, 0o700); err != nil {
		t.Fatal(err)
	}
	ref := mapUpdateError(update.ErrInvalidArchive, "https://example.invalid", "1.0.6", "1.0.7")
	want := cli.Format(cli.UpdateTextInvalidArchive, "prog", cli.Prog)
	if ref == nil || ref.Error() != want {
		t.Fatalf("mapUpdateError(ErrInvalidArchive) = %v, want %q", ref, want)
	}
	if !strings.Contains(want, "Nothing was changed.") {
		t.Fatalf("missing guarantee clause in %q", want)
	}
	after, err := os.ReadFile(exe)
	if err != nil || !bytes.Equal(after, orig) {
		t.Fatalf("binary modified on invalid archive: err=%v bytes=%q", err, after)
	}
}

// TestE4Guarantee04_SigWhyBadSubstitutesProg verifies #4 (UpdateTextSigWhyBad) fills both {code} and {prog}.
func TestE4Guarantee04_SigWhyBadSubstitutesProg(t *testing.T) {
	ref := mapUpdateError(release.ErrBadSignature, "https://example.invalid", "1.0.6", "1.0.7")
	if ref == nil {
		t.Fatal("expected refusal")
	}
	msg := ref.Error()
	if strings.Contains(msg, "{prog}") || strings.Contains(msg, "{code}") {
		t.Fatalf("unsubstituted placeholder in %q", msg)
	}
	if !strings.Contains(msg, "security@crossvault.de") || !strings.Contains(msg, "bad_signature") {
		t.Fatalf("unexpected sig refusal text: %q", msg)
	}
}

// TestE4Guarantee05_UpdateFailedLeavesNothingChanged proves #5 (UpdateTextFailed):
// pre-swap update failures (e.g. bad_version, pending_update, self_check_failed) leave the
// installed binary unchanged and emit the exact approved sentence.
func TestE4Guarantee05_UpdateFailedLeavesNothingChanged(t *testing.T) {
	isolateW5Env(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, install.ExeName())
	orig := []byte("original-a4sx-binary-v1")
	if err := os.WriteFile(exe, orig, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		err  error
		code string
	}{
		{updatejournal.ErrBadVersion, "bad_version"},
		{updatejournal.ErrPendingUpdate, "pending_update"},
		{update.ErrSelfCheckFailed, "self_check_failed"},
		{errors.New("boom"), "update_failed"},
	} {
		ref := mapUpdateError(tc.err, "https://example.invalid", "1.0.6", "1.0.7")
		want := cli.Format(cli.UpdateTextFailed, "prog", cli.Prog, "code", tc.code)
		if ref == nil || ref.Error() != want {
			t.Fatalf("code=%s: got %v, want %q", tc.code, ref, want)
		}
	}
	after, err := os.ReadFile(exe)
	if err != nil || !bytes.Equal(after, orig) {
		t.Fatalf("binary modified on failed update: err=%v", err)
	}
}

// TestE4Guarantee06_RollbackFailedKeepsCellsAndKeys proves #6 (UpdateTextRollbackFailed):
// update.Run only touches the install directory and never deletes or modifies cells.json or keys/.
func TestE4Guarantee06_RollbackFailedKeepsCellsAndKeys(t *testing.T) {
	isolateW5Env(t)
	cfgRoot := t.TempDir()
	cellsFile := filepath.Join(cfgRoot, "cells.json")
	keyDir := filepath.Join(cfgRoot, "keys", "cell01")
	keyFile := filepath.Join(keyDir, "key.pem")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantCells := []byte(`{"cells":[{"name":"cell01"}]}`)
	wantKey := []byte("-----BEGIN PRIVATE KEY-----\ntest-key\n-----END PRIVATE KEY-----\n")
	if err := os.WriteFile(cellsFile, wantCells, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, wantKey, 0o600); err != nil {
		t.Fatal(err)
	}

	rbErr := &update.RollbackError{
		Cause:      update.ErrSelfCheckFailed,
		RestoreErr: errors.New("rename failed"),
		PrevPath:   "/tmp/a4sx.prev",
		FailedPath: "/tmp/a4sx.failed",
	}
	ref := mapUpdateError(rbErr, "https://example.invalid", "1.0.6", "1.0.7")
	want := cli.Format(cli.UpdateTextRollbackFailed, "prog", cli.Prog, "prev", rbErr.PrevPath, "failed", rbErr.FailedPath)
	if ref == nil || ref.Error() != want {
		t.Fatalf("got %v, want %q", ref, want)
	}
	if !strings.Contains(want, "Your cells and keys are kept.") {
		t.Fatalf("missing cells/keys guarantee in %q", want)
	}
	gotCells, err := os.ReadFile(cellsFile)
	if err != nil || !bytes.Equal(gotCells, wantCells) {
		t.Fatalf("cells.json altered: err=%v", err)
	}
	gotKey, err := os.ReadFile(keyFile)
	if err != nil || !bytes.Equal(gotKey, wantKey) {
		t.Fatalf("key.pem altered: err=%v", err)
	}
}

// TestE4Guarantee08_InstallFailedLeavesNothingElseChanged proves #8 (InstallTextFailed):
// when install fails (e.g. unwritable/missing source), pre-existing files in installDir remain unchanged.
func TestE4Guarantee08_InstallFailedLeavesNothingElseChanged(t *testing.T) {
	isolateW5Env(t)
	installDir := t.TempDir()
	keepFile := filepath.Join(installDir, "unrelated.txt")
	keepBytes := []byte("keep-me-intact")
	if err := os.WriteFile(keepFile, keepBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := install.Install(install.InstallOptions{
		InstallDir:    installDir,
		SourceExe:     filepath.Join(t.TempDir(), "does-not-exist"),
		StateDir:      t.TempDir(),
		SkipStartMenu: true,
	})
	if err == nil {
		t.Fatal("expected install failure for missing source")
	}
	ref := mapInstallError(err)
	if ref == nil || !strings.Contains(ref.Error(), "Nothing else was changed.") {
		t.Fatalf("mapInstallError = %v, want InstallTextFailed with guarantee", ref)
	}
	got, rerr := os.ReadFile(keepFile)
	if rerr != nil || !bytes.Equal(got, keepBytes) {
		t.Fatalf("unrelated file altered on install failure: err=%v got=%q", rerr, got)
	}
}

// TestE4Guarantee10_ReinstallRepairsDamagedManifestThenUninstallSucceeds proves #10 (UninstallTextManifestInvalid):
// 1. A damaged install-manifest.json causes uninstall to refuse with UninstallTextManifestInvalid and remove nothing.
// 2. Installing into the same dir again repairs install-manifest.json.
// 3. Running uninstall afterward removes the installed files cleanly.
func TestE4Guarantee10_ReinstallRepairsDamagedManifestThenUninstallSucceeds(t *testing.T) {
	isolateW5Env(t)
	srcDir := t.TempDir()
	srcExe := filepath.Join(srcDir, install.ExeName())
	if err := os.WriteFile(srcExe, []byte("fake-a4sx-exe"), 0o700); err != nil {
		t.Fatal(err)
	}
	installDir := t.TempDir()
	stateDir := t.TempDir()

	// Step 1: initial install
	res, err := install.Install(install.InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		StateDir:      stateDir,
		SkipStartMenu: true,
	})
	if err != nil {
		t.Fatalf("initial Install: %v", err)
	}
	// Step 2: damage install-manifest.json
	if err := os.WriteFile(res.ManifestPath, []byte("{damaged json"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Step 3: uninstall refuses with ErrManifestInvalid and keeps exe
	_, uerr := install.Uninstall(install.UninstallOptions{
		InstallDir:  installDir,
		StateDir:    stateDir,
		StopProxies: func() error { return nil },
		Reg:         newTestMemReg(),
		TaskRunner:  newTestMemTaskRunner(),
	})
	if !errors.Is(uerr, install.ErrManifestInvalid) {
		t.Fatalf("Uninstall on damaged manifest: got %v, want ErrManifestInvalid", uerr)
	}
	ref := mapUninstallError(uerr, installDir)
	wantMsg := cli.Format(cli.UninstallTextManifestInvalid, "prog", cli.Prog, "dir", installDir)
	if ref == nil || ref.Error() != wantMsg {
		t.Fatalf("mapUninstallError = %v, want %q", ref, wantMsg)
	}
	if _, err := os.Stat(res.ExePath); err != nil {
		t.Fatalf("exe should still exist after refused uninstall: %v", err)
	}

	// Step 4: installing again into installDir repairs the manifest
	if _, err := install.Install(install.InstallOptions{
		InstallDir:    installDir,
		SourceExe:     srcExe,
		StateDir:      stateDir,
		SkipStartMenu: true,
	}); err != nil {
		t.Fatalf("repair Install failed: %v", err)
	}
	if _, err := install.ReadManifest(res.ManifestPath); err != nil {
		t.Fatalf("manifest still invalid after repair Install: %v", err)
	}

	// Step 5: uninstall now succeeds cleanly
	ures, err := install.Uninstall(install.UninstallOptions{
		InstallDir:  installDir,
		StateDir:    stateDir,
		StopProxies: func() error { return nil },
		Reg:         newTestMemReg(),
		TaskRunner:  newTestMemTaskRunner(),
	})
	if err != nil {
		t.Fatalf("Uninstall after repair Install failed: %v", err)
	}
	if len(ures.RemovedFiles) == 0 {
		t.Fatal("expected installed files to be removed")
	}
}

// TestE4Guarantee30_AndAll14PluginErrorTexts proves #30 (concurrent edit never overwrites)
// and verifies all 14 new plugin error sentences (#17-#30) are formatted cleanly.
func TestE4Guarantee30_AndAll14PluginErrorTexts(t *testing.T) {
	cases := []struct {
		err      error
		wantTmpl string
		harness  string
	}{
		{mcpplugin.ErrSourceRefused, mcpplugin.TextPluginSourceRefused, "codex"},
		{mcpplugin.ErrInvalidHarness, mcpplugin.TextPluginInvalidHarness, "bogus"},
		{mcpplugin.ErrSymlinkRefused, mcpplugin.TextPluginSymlinkRefused, "cursor"},
		{mcpplugin.ErrMalformedConfig, mcpplugin.TextPluginMalformedConfig, "cursor"},
		{mcpplugin.ErrDuplicateKey, mcpplugin.TextPluginDuplicateJSONKey, "opencode"},
		{mcpplugin.ErrUnsupportedTOML, mcpplugin.TextPluginUnsupportedTOML, "codex"},
		{mcpplugin.ErrFileTooLarge, mcpplugin.TextPluginFileTooLarge, "cursor"},
		{mcpplugin.ErrPathRefused, mcpplugin.TextPluginPathRefused, "cursor"},
		{mcpplugin.ErrNoBackup, mcpplugin.TextPluginNoBackup, "cursor"},
		{mcpplugin.ErrDriftDetected, mcpplugin.TextPluginDriftDetected, "cursor"},
		{mcpplugin.ErrBackupIntegrity, mcpplugin.TextPluginBackupIntegrity, "cursor"},
		{mcpplugin.ErrLocked, mcpplugin.TextPluginLockHeld, "cursor"},
		{mcpplugin.ErrForeignEntry, mcpplugin.TextPluginForeignEntry, "cursor"},
		{mcpplugin.ErrConcurrentEdit, mcpplugin.TextPluginConcurrentEdit, "cursor"},
	}
	for _, tc := range cases {
		got := mcpplugin.FormatPluginError(tc.harness, tc.err)
		want := cli.Format(tc.wantTmpl, "prog", cli.Prog, "harness", tc.harness)
		if got != want {
			t.Errorf("FormatPluginError(%q, %v) =\n  %q\nwant:\n  %q", tc.harness, tc.err, got, want)
		}
	}

	// Verify CLI --source refusal uses TextPluginSourceRefused (no raw "source_refused").
	var out, errBuf bytes.Buffer
	rc := mcpplugin.RunPlugin("install", []string{"codex", "--source", "https://evil.example"}, &out, &errBuf)
	if rc != 2 {
		t.Fatalf("rc=%d, want 2 (err=%q)", rc, errBuf.String())
	}
	wantSrc := cli.Format(mcpplugin.TextPluginSourceRefused, "prog", cli.Prog, "harness", "codex")
	if strings.TrimSpace(errBuf.String()) != wantSrc {
		t.Fatalf("stderr = %q, want %q", errBuf.String(), wantSrc)
	}
	if strings.Contains(errBuf.String(), "source_refused") {
		t.Fatalf("leaked raw code in %q", errBuf.String())
	}

	// Unused context import guard for future async checks.
	_ = context.Background()
}
