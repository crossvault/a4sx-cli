package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func setupGoBackHintUpdateTest(t *testing.T, prevVer, newVer string) string {
	t.Helper()
	notTheMacWay(t)
	root := isolateW5Env(t)
	withWindowsTargetOSOnDarwin(t)
	t.Setenv("A4SX_STATE_DIR", "")

	origVer := cli.Version
	origRun := updateRunFunc
	origHooks := updateHooks
	t.Cleanup(func() {
		cli.Version = origVer
		updateRunFunc = origRun
		updateHooks = origHooks
	})

	cli.Version = prevVer
	updateHooks = updateTestHooks{}
	updateRunFunc = func(_ context.Context, _ update.Options) (*update.Result, error) {
		return &update.Result{
			Version:  newVer,
			ExePath:  filepath.Join(t.TempDir(), install.ExeName()),
			PrevPath: filepath.Join(t.TempDir(), install.ExeName()+".prev"),
			Artifact: release.BinaryArtifact{SHA256: strings.Repeat("a", 64)},
			Manifest: &release.ReleaseManifest{Version: newVer, KeyID: "a4sx-cli-release-2026-12"},
		}, nil
	}
	return root
}

func TestUpdateGoBackHintNormalUpgrade(t *testing.T) {
	setupGoBackHintUpdateTest(t, "1.0.1", "1.0.2")

	rc, out, errOut := runCapture([]string{"update"})
	if rc != 0 || errOut != "" {
		t.Fatalf("expected success, rc=%d out=%q err=%q", rc, out, errOut)
	}
	wantLine := "To go back: a4sx update --version 1.0.1 --allow-downgrade"
	found := false
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if line == wantLine {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected exact hint line %q in output:\n%s", wantLine, out)
	}
}

func TestUpdateGoBackHintOmittedWhenSameOrInvalidPrev(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prevVer string
		newVer  string
	}{
		{"same_version", "1.0.2", "1.0.2"},
		{"empty_prev", "", "1.0.2"},
		{"invalid_semver_prev", "dev", "1.0.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupGoBackHintUpdateTest(t, tc.prevVer, tc.newVer)
			rc, out, errOut := runCapture([]string{"update"})
			if rc != 0 || errOut != "" {
				t.Fatalf("expected success, rc=%d out=%q err=%q", rc, out, errOut)
			}
			if strings.Contains(out, "To go back:") {
				t.Fatalf("expected go-back hint omitted for %s, got:\n%s", tc.name, out)
			}
		})
	}
}

func TestUpdateGoBackHintBadVersionsAndJSON(t *testing.T) {
	t.Run("v1_bad_versions_omits_hint", func(t *testing.T) {
		setupGoBackHintUpdateTest(t, "1.0.1", "1.0.2")
		orchDir := filepath.Dir(install.ResolveDesktopJournalPath())
		if err := os.MkdirAll(orchDir, 0o700); err != nil {
			t.Fatal(err)
		}
		v1 := `{"v":1,"state":"idle","bad_versions":[{"version":"1.0.1","reason":"self_check_failed","marked_at":"2026-12-23T00:00:00Z"}]}`
		if err := os.WriteFile(filepath.Join(orchDir, "update-state.json"), []byte(v1), 0o600); err != nil {
			t.Fatal(err)
		}

		rc, out, errOut := runCapture([]string{"update"})
		if rc != 0 || errOut != "" {
			t.Fatalf("expected success, rc=%d out=%q err=%q", rc, out, errOut)
		}
		if strings.Contains(out, "To go back:") {
			t.Fatalf("expected go-back hint omitted when prev in v1 bad_versions, got:\n%s", out)
		}
	})

	t.Run("v2_bad_versions_omits_hint", func(t *testing.T) {
		setupGoBackHintUpdateTest(t, "1.0.1", "1.0.2")
		orchDir := filepath.Dir(install.ResolveDesktopJournalPath())
		if err := os.MkdirAll(orchDir, 0o700); err != nil {
			t.Fatal(err)
		}
		v2 := `{"v":2,"state":"idle","bad_versions":[{"version":"1.0.1","reason":"crash_loop","marked_at":"2026-12-23T00:00:00Z"}]}`
		if err := os.WriteFile(filepath.Join(orchDir, "update-state-v2.json"), []byte(v2), 0o600); err != nil {
			t.Fatal(err)
		}

		rc, out, errOut := runCapture([]string{"update"})
		if rc != 0 || errOut != "" {
			t.Fatalf("expected success, rc=%d out=%q err=%q", rc, out, errOut)
		}
		if strings.Contains(out, "To go back:") {
			t.Fatalf("expected go-back hint omitted when prev in v2 bad_versions, got:\n%s", out)
		}
	})

	t.Run("json_mode_keeps_json_clean", func(t *testing.T) {
		setupGoBackHintUpdateTest(t, "1.0.1", "1.0.2")

		rc, out, errOut := runCapture([]string{"update", "--json"})
		if rc != 0 || errOut != "" {
			t.Fatalf("expected JSON success, rc=%d out=%q err=%q", rc, out, errOut)
		}
		if strings.Contains(out, "To go back:") {
			t.Fatalf("JSON stdout must never include go-back hint, got:\n%s", out)
		}
		doc := decodeJSONMap(t, out)
		if doc["ok"] != true || doc["version"] != "1.0.2" || doc["previous_version"] != "1.0.1" {
			t.Fatalf("unexpected JSON doc: %v", doc)
		}
	})
}

func TestUpdateGoBackHintOmittedBelowReleaseFloor(t *testing.T) {
	setupGoBackHintUpdateTest(t, "0.59.100", "1.0.2")
	rc, out, errOut := runCapture([]string{"update"})
	if rc != 0 || errOut != "" {
		t.Fatalf("expected success, rc=%d out=%q err=%q", rc, out, errOut)
	}
	if strings.Contains(out, "To go back:") {
		t.Fatalf("expected go-back hint omitted when prev < ReleaseFloor, got:\n%s", out)
	}
}

func TestUpdateCLIBadVersionAutomaticVsExplicitRetry(t *testing.T) {
	notTheMacWay(t)
	isolateW5Env(t)
	withWindowsTargetOSOnDarwin(t)

	origVer := cli.Version
	origRun := updateRunFunc
	origHooks := updateHooks
	t.Cleanup(func() {
		cli.Version = origVer
		updateRunFunc = origRun
		updateHooks = origHooks
	})

	cli.Version = "0.59.160"
	updateHooks = updateTestHooks{}

	var gotOpts update.Options
	updateRunFunc = func(_ context.Context, opts update.Options) (*update.Result, error) {
		gotOpts = opts
		if opts.Automatic {
			return nil, updatejournal.ErrBadVersion
		}
		return &update.Result{
			Version:  opts.TargetVersion,
			ExePath:  filepath.Join(t.TempDir(), install.ExeName()),
			PrevPath: filepath.Join(t.TempDir(), install.ExeName()+".prev"),
			Artifact: release.BinaryArtifact{SHA256: strings.Repeat("d", 64)},
			Manifest: &release.ReleaseManifest{Version: opts.TargetVersion, KeyID: "a4sx-cli-release-2026-12"},
		}, nil
	}

	// 1. Default `a4sx update` (no --version) sets Automatic=true and maps ErrBadVersion -> "bad_version".
	rc, out, _ := runCapture([]string{"update", "--json"})
	if rc != 1 || !gotOpts.Automatic {
		t.Fatalf("default `a4sx update`: rc=%d Automatic=%v out=%s", rc, gotOpts.Automatic, out)
	}
	doc := decodeJSONMap(t, out)
	if errObj, _ := doc["error"].(map[string]any); errObj["code"] != "bad_version" {
		t.Fatalf("expected error code bad_version, got %v", doc)
	}

	// 2. Explicit `a4sx update --version 0.59.161` sets Automatic=false (AllowBadVersion=true) and succeeds.
	rc, out, errOut := runCapture([]string{"update", "--version", "0.59.161", "--json"})
	if rc != 0 || errOut != "" || gotOpts.Automatic || gotOpts.TargetVersion != "0.59.161" {
		t.Fatalf("explicit retry `a4sx update --version 0.59.161`: rc=%d Automatic=%v target=%q out=%s err=%q",
			rc, gotOpts.Automatic, gotOpts.TargetVersion, out, errOut)
	}
}
