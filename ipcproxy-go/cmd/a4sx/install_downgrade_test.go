package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// No test here asks the host's real Task Scheduler (uninstall does when a manifest records no task); tests that need
// a task set their own.
func init() {
	queryWatchdogTaskXMLFn = func(string) ([]byte, bool, error) { return nil, false, nil }
}

func TestMapInstallErrorDowngradeVerbatim(t *testing.T) {
	err := mapInstallError(&install.DowngradeError{
		Component:  "cli",
		Installed:  "1.0.2",
		Source:     "1.0.1",
		InstallDir: `C:\Users\alice\AppData\Local\Programs\a4sx\native`,
	})
	var ref *cli.Refusal
	if !errors.As(err, &ref) {
		t.Fatalf("expected *cli.Refusal, got %T (%v)", err, err)
	}
	if ref.Code != "downgrade_refused" {
		t.Fatalf("ref.Code = %q, want downgrade_refused", ref.Code)
	}
	want := `a4sx: a newer version (1.0.2) is already installed in C:\Users\alice\AppData\Local\Programs\a4sx\native, so 1.0.1 doesn't replace it. Nothing was changed.`
	if ref.Message != want {
		t.Fatalf("ref.Message = %q, want %q", ref.Message, want)
	}
}

func TestRunInstallForwardsSourceAppVersion(t *testing.T) {
	notTheMacWay(t)
	origRun := installRunFunc
	origHooks := installHooks
	origVer := cli.Version
	t.Cleanup(func() {
		installRunFunc = origRun
		installHooks = origHooks
		cli.Version = origVer
	})

	cli.Version = "1.0.2"
	installHooks = installTestHooks{
		sourceExe:        filepath.Join(t.TempDir(), install.ExeName()),
		sourceAppVersion: "0.1.4-beta",
		skipStartMenu:    true,
		probeInstalledCLIVersion: func(context.Context, string) (string, error) {
			return "1.0.2", nil
		},
	}

	var gotOpts install.InstallOptions
	installRunFunc = func(opts install.InstallOptions) (*install.InstallResult, error) {
		gotOpts = opts
		return nil, &install.DowngradeError{
			Component:  "app",
			Installed:  "0.1.5-beta",
			Source:     opts.SourceAppVersion,
			InstallDir: opts.InstallDir,
		}
	}

	var out, errBuf bytes.Buffer
	_, err := cmdInstall(cli.Streams{Out: &out, Err: &errBuf}, []string{"--dir", t.TempDir(), "--yes"})
	if gotOpts.SourceAppVersion != "0.1.4-beta" || gotOpts.SourceCLIVersion != "1.0.2" {
		t.Fatalf("forwarded versions = (cli:%q, app:%q), want (1.0.2, 0.1.4-beta)", gotOpts.SourceCLIVersion, gotOpts.SourceAppVersion)
	}
	var ref *cli.Refusal
	if !errors.As(err, &ref) || ref.Code != "downgrade_refused" {
		t.Fatalf("expected downgrade_refused, got %v", err)
	}
}

func TestStopWatchdogForUninstallSkipsUnrelatedTask(t *testing.T) {
	origOS := targetOSFunc
	origQuery := queryWatchdogTaskXMLFn
	origEnd := endWatchdogTaskFunc
	origPIDPath := watchdogPIDPathFunc
	t.Cleanup(func() {
		targetOSFunc = origOS
		queryWatchdogTaskXMLFn = origQuery
		endWatchdogTaskFunc = origEnd
		watchdogPIDPathFunc = origPIDPath
	})

	tmp := t.TempDir()
	otherDir := filepath.Join(tmp, "live-native")
	isoDir := filepath.Join(tmp, "isolated-copy")
	if err := os.MkdirAll(isoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Write a valid manifest with NO scheduled_task field.
	if err := install.WriteManifest(filepath.Join(isoDir, install.ManifestFileName), &install.Manifest{
		V:          install.ManifestVersion,
		InstallDir: isoDir,
		ExePath:    filepath.Join(isoDir, install.ExeName()),
		Files:      []string{filepath.Join(isoDir, install.ExeName())},
	}); err != nil {
		t.Fatal(err)
	}

	targetOSFunc = func() string { return "windows" }
	watchdogPIDPathFunc = func() string { return "" }

	// Case 1: task XML points to otherDir (NOT isoDir) -> MUST NOT end task.
	taskXML := install.EncodeUTF16LE(`<Task><Actions><Exec><Command>` + filepath.Join(otherDir, install.WatchdogExeName()) + `</Command></Exec></Actions></Task>`)
	queryWatchdogTaskXMLFn = func(string) ([]byte, bool, error) { return taskXML, true, nil }
	ended := ""
	endWatchdogTaskFunc = func(name string) error { ended = name; return nil }
	if _, err := stopWatchdogForUninstall(isoDir); err != nil {
		t.Fatalf("stopWatchdogForUninstall(unrelated): %v", err)
	}
	if ended != "" {
		t.Fatalf("stopWatchdogForUninstall MUST NOT end unrelated task, ended %q", ended)
	}

	// Case 2: task XML points into isoDir -> MUST end task.
	isoXML := install.EncodeUTF16LE(`<Task><Actions><Exec><Command>` + filepath.Join(isoDir, install.WatchdogExeName()) + `</Command></Exec></Actions></Task>`)
	queryWatchdogTaskXMLFn = func(string) ([]byte, bool, error) { return isoXML, true, nil }
	if _, err := stopWatchdogForUninstall(isoDir); err != nil {
		t.Fatalf("stopWatchdogForUninstall(matching): %v", err)
	}
	if ended == "" {
		t.Fatalf("stopWatchdogForUninstall SHOULD end task pointing into installDir")
	}
}
