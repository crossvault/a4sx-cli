package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestHelpMeBundleFlagDefaultOff(t *testing.T) {
	t.Setenv(status.EnvHelpMeBundle, "")
	if status.HelpMeBundleEnabled() {
		t.Fatalf("expected HelpMeBundleEnabled()=false by default")
	}

	ui := newUI(status.Amdx{Bin: "fake-a4sx"}, nil, false)
	ui.prefsDir = t.TempDir()
	if ui.Info()["help_me_bundle_enabled"] != false {
		t.Fatalf("expected Info()[help_me_bundle_enabled]=false by default")
	}

	prev := ui.BuildSupportBundle(false)
	if prev.OK || !prev.Unavailable || len(prev.Files) != 0 || prev.PreviewID != "" {
		t.Fatalf("expected unavailable preview when flag OFF, got %+v", prev)
	}
	res := ui.SaveSupportBundle("nonexistent")
	if res.OK || !res.Unavailable || res.Status != status.ActionStatusUnavailable {
		t.Fatalf("expected unavailable save when flag OFF, got %+v", res)
	}
}

func TestSupportBundlePreviewFreezeSaveDiscardAndTTL(t *testing.T) {
	t.Setenv(status.EnvHelpMeBundle, "1")
	now := time.Date(2026, 12, 25, 10, 55, 0, 0, time.UTC)
	origNow := supportNowFn
	origDialog := saveSupportFileDialogFn
	origProbe := supportProbeFn
	defer func() {
		supportNowFn = origNow
		saveSupportFileDialogFn = origDialog
		supportProbeFn = origProbe
	}()
	supportNowFn = func() time.Time { return now }
	supportProbeFn = func(ctx context.Context) supportbundle.ProbeResult {
		t.Fatal("probe must not run when includeProbe=false")
		return supportbundle.ProbeResult{}
	}

	tmp := t.TempDir()
	ui := newUI(status.Amdx{Bin: "fake-a4sx"}, nil, false)
	ui.prefsDir = tmp
	ui.installManifestDir = tmp
	ui.installAutostartReadFn = func() (bool, string, bool, error) { return true, "", true, nil }
	ui.snap = &status.Snapshot{
		Host: "secret-workstation.internal.invalid",
		Me:   map[string]any{"email": "alice@example.org", "name": "Alice Wonderland"},
		Cells: map[string]any{
			"cells": []any{map[string]any{"name": "secret-cell-1", "instance_id": "ins_SECRET12345"}},
		},
		Meshes: map[string]any{
			"meshes": []any{map[string]any{"name": "secret-mesh-1", "mesh_id": "msh_SECRET12345"}},
		},
		Proxies: map[string]status.ProxyStatus{
			"k1": {
				Cell:               "secret-cell-1",
				InstanceID:         "ins_SECRET12345",
				MeshID:             "msh_SECRET12345",
				ConversationID:     "conv-secret-999",
				WaitingReplyPeer:   "waiting-peer-secret",
				PendingSendDraftID: "draft-secret-777",
				Harness:            "claude-code",
				Reachable:          true,
				Bound:              true,
				Watching:           true,
			},
		},
		Errors: map[string]string{
			"me": "HTTP 401 unauthorized a4sx_rt_SECRETREVOKED999",
		},
		HostSetup: &status.HostSetup{
			Watchdog: status.WatchdogStatus{Supported: true, Enabled: true, TaskName: "a4sx-watchdog-secret"},
		},
	}

	prev := ui.BuildSupportBundle(false)
	if !prev.OK || prev.PreviewID == "" || prev.FileCount != 4 || prev.PrivacyScan != "passed" {
		t.Fatalf("BuildSupportBundle failed: %+v", prev)
	}
	for _, want := range supportbundle.AllowedFiles {
		if _, ok := prev.Files[want]; !ok {
			t.Fatalf("preview missing %s", want)
		}
	}
	// Verify zero leaked private fields across ALL preview files.
	for name, content := range prev.Files {
		for _, leak := range []string{
			"secret-workstation", "alice@example.org", "Alice Wonderland",
			"secret-cell-1", "secret-mesh-1", "ins_SECRET12345", "msh_SECRET12345",
			"conv-secret-999", "waiting-peer-secret", "draft-secret-777",
			"a4sx_rt_SECRETREVOKED999", "a4sx-watchdog-secret",
		} {
			if strings.Contains(strings.ToLower(content), strings.ToLower(leak)) {
				t.Fatalf("LEAK in preview file %s: %q", name, leak)
			}
		}
	}

	// Capture exact frozen ZIP bytes BEFORE mutating Snapshot!
	ui.supportMu.Lock()
	expectedZIP := append([]byte(nil), ui.supportPreview.zip...)
	ui.supportMu.Unlock()

	// Mutate Snapshot drastically — Save MUST write the exact reviewed bytes, never re-collect.
	ui.mu.Lock()
	ui.snap.Cells = map[string]any{"cells": []any{}}
	ui.mu.Unlock()

	// Cancel save dialog: preview MUST remain available.
	saveSupportFileDialogFn = func(*UI, string) (string, error) { return "", nil }
	if res := ui.SaveSupportBundle(prev.PreviewID); res.OK || res.Status != status.ActionStatusCancelled {
		t.Fatalf("expected cancelled save, got %+v", res)
	}

	// Save to temp ZIP: must match exact frozen bytes byte-for-byte.
	outZip := filepath.Join(tmp, "saved.zip")
	saveSupportFileDialogFn = func(*UI, string) (string, error) { return outZip, nil }
	if res := ui.SaveSupportBundle(prev.PreviewID); !res.OK || res.Status != status.ActionStatusOK {
		t.Fatalf("expected successful save, got %+v", res)
	}
	gotZIP, err := os.ReadFile(outZip)
	if err != nil {
		t.Fatalf("read saved zip: %v", err)
	}
	if !bytes.Equal(gotZIP, expectedZIP) {
		t.Fatalf("saved ZIP differs from frozen reviewed preview bytes")
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(outZip); err == nil && fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 perms, got %o", fi.Mode().Perm())
		}
	}
	// After successful save, preview slot must be cleared.
	if res := ui.SaveSupportBundle(prev.PreviewID); res.OK {
		t.Fatalf("expected second save of consumed previewID to fail")
	}

	// Discard test.
	prev2 := ui.BuildSupportBundle(false)
	if !prev2.OK {
		t.Fatalf("BuildSupportBundle 2 failed: %+v", prev2)
	}
	ui.DiscardSupportBundle(prev2.PreviewID)
	if res := ui.SaveSupportBundle(prev2.PreviewID); res.OK {
		t.Fatalf("expected save after Discard to fail")
	}

	// TTL expiry test.
	prev3 := ui.BuildSupportBundle(false)
	if !prev3.OK {
		t.Fatalf("BuildSupportBundle 3 failed: %+v", prev3)
	}
	now = now.Add(supportPreviewTTL + time.Second)
	if res := ui.SaveSupportBundle(prev3.PreviewID); res.OK || res.Status != status.ActionStatusTimeout {
		t.Fatalf("expected timeout after TTL, got %+v", res)
	}
}

func TestSupportBundleRefusalExposesZeroBytes(t *testing.T) {
	t.Setenv(status.EnvHelpMeBundle, "1")
	origBuild := supportBuildFn
	defer func() { supportBuildFn = origBuild }()

	ui := newUI(status.Amdx{Bin: "fake-a4sx"}, nil, false)
	ui.prefsDir = t.TempDir()
	ui.installAutostartReadFn = func() (bool, string, bool, error) { return true, "", true, nil }

	// Seed a valid preview first, then verify a refusal clears it and exposes zero bytes.
	prev1 := ui.BuildSupportBundle(false)
	if !prev1.OK {
		t.Fatalf("seed preview failed: %+v", prev1)
	}

	supportBuildFn = func(opts supportbundle.Options) (*supportbundle.Bundle, error) {
		return nil, supportbundle.ErrPrivacyRefused
	}
	ref := ui.BuildSupportBundle(false)
	if ref.OK || !ref.Refused || len(ref.Files) != 0 || ref.PreviewID != "" || ref.Message != supportbundle.RefusalMessage {
		t.Fatalf("expected fail-closed refusal with 0 bytes, got %+v", ref)
	}
	if res := ui.SaveSupportBundle(prev1.PreviewID); res.OK {
		t.Fatalf("expected previous preview cleared after refusal")
	}
}
