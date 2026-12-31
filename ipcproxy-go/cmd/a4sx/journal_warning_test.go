package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

// A person reads one sentence about the update journal, --json has the code, and never the other way round.
func TestJournalWarningIsOneSentence(t *testing.T) {
	const inUse = "a4sx couldn't read the record of the last update, so nothing was changed. Another program may be using it. Try again in a minute."
	sentences := map[string]string{
		"":                                    "",
		updatejournal.WarnSetAside:            "The record of the last update was damaged. a4sx kept it under another name and started a new one.",
		updatejournal.WarnNewer:               "This was updated by a newer a4sx.",
		updatejournal.WarnUnreadableAside:     "The record of the last update couldn't be read. a4sx kept it under another name and started a new one.",
		updatejournal.WarnSetAsideOnly:        "The record of the last update was damaged. a4sx kept it under another name.",
		updatejournal.WarnUnreadableAsideOnly: "The record of the last update couldn't be read. a4sx kept it under another name.",
		updatejournal.WarnUnreadable:          "a4sx couldn't read the record of the last update and left it as it was. The next update tries again.",
	}
	setupGoBackHintUpdateTest(t, "1.0.1", "1.0.2")
	root := t.TempDir()
	exe := filepath.Join(root, "a4sx")
	if err := os.WriteFile(exe, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	inst, uninst, hooks, goos := installRunFunc, uninstallRunFunc, installHooks, targetOSFunc
	t.Cleanup(func() { installRunFunc, uninstallRunFunc, installHooks, targetOSFunc = inst, uninst, hooks, goos })
	targetOSFunc = func() string { return "linux" }
	installHooks = installTestHooks{sourceExe: exe, skipStartMenu: true}

	code, fail := "", error(nil)
	installRunFunc = func(o install.InstallOptions) (*install.InstallResult, error) {
		return &install.InstallResult{InstallDir: o.InstallDir, ExePath: exe, JournalWarning: code}, fail
	}
	uninstallRunFunc = func(install.UninstallOptions) (*install.UninstallResult, error) {
		return &install.UninstallResult{JournalWarning: code}, fail
	}
	updateRunFunc = func(context.Context, update.Options) (*update.Result, error) {
		return &update.Result{Version: "1.0.2", ExePath: exe, Manifest: &release.ReleaseManifest{Version: "1.0.2"}, JournalWarning: code}, fail
	}
	commands := [][]string{{"install", "--dir", root}, {"update"}, {"uninstall", "--dir", root, "--skip-stop-proxies"}}

	for c, want := range sentences {
		code = c
		for _, cmd := range commands {
			rc, out, errOut := runCapture(cmd)
			if rc != 0 || strings.TrimSpace(errOut) != want || strings.Contains(out+errOut, "rollback_journal") {
				t.Errorf("%v, %q: rc %d, %q %q", cmd, c, rc, out, errOut)
			}
			rc, out, errOut = runCapture(append(cmd[:len(cmd):len(cmd)], "--json"))
			got, _ := decodeJSONMap(t, out)["journal_warning"].(string)
			if rc != 0 || got != c || errOut != "" {
				t.Errorf("%v --json, %q: rc %d, %q %q", cmd, c, rc, out, errOut)
			}
		}
	}
	code, fail = "", fmt.Errorf("%w: held", updatejournal.ErrUnreadable)
	for _, cmd := range commands[:2] { // an uninstall never stops because of it
		rc, _, errOut := runCapture(cmd)
		if rc == 0 || strings.TrimSpace(errOut) != inUse {
			t.Errorf("%v: rc %d, %q", cmd, rc, errOut)
		}
		_, out, _ := runCapture(append(cmd[:len(cmd):len(cmd)], "--json"))
		e, _ := decodeJSONMap(t, out)["error"].(map[string]any)
		if e["code"] != updatejournal.WarnUnreadable || e["message"] != inUse {
			t.Errorf("%v --json: %s", cmd, out)
		}
	}
}
