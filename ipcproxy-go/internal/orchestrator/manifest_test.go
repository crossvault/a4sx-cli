package orchestrator

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestHostManifestUpsertNoAutostartOverrideAndUpdates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "orchestrator", HostManifestFileName)

	// Insert new target: neither autostart nor comes_back_after_restart is written by default (B2: bindings.json owns it).
	err := UpsertHostManifestTarget(path, HostManifestTarget{
		InstanceID: "ins_alpha01",
		CellName:   "alpha",
		Harness:    "claude-code",
	})
	if err != nil {
		t.Fatalf("UpsertHostManifestTarget: %v", err)
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat manifest: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("manifest perm = %04o, want 0600", perm)
		}
	}

	m, err := LoadHostManifest(path)
	if err != nil {
		t.Fatalf("LoadHostManifest: %v", err)
	}
	if m.V != HostManifestVersion || len(m.Targets) != 1 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	got := m.Targets[0]
	if got.InstanceID != "ins_alpha01" || got.CellName != "alpha" || got.Harness != "claude-code" {
		t.Fatalf("unexpected target: %+v", got)
	}

	// Verify neither `autostart` nor `comes_back_after_restart` is written to host-manifest.json on launch/attach upsert.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	targets, _ := rawMap["targets"].([]any)
	t0, _ := targets[0].(map[string]any)
	if _, has := t0["comes_back_after_restart"]; has {
		t.Fatalf("host-manifest.json must not emit comes_back_after_restart: %#v", t0)
	}
	if _, has := t0["autostart"]; has {
		t.Fatalf("host-manifest.json must not emit autostart when false: %#v", t0)
	}

	// Upsert same instance ID with updated name and tuning; existing fields preserved when zero.
	err = UpsertHostManifestTarget(path, HostManifestTarget{
		InstanceID: "ins_alpha01",
		CellName:   "alpha-renamed",
		WindowSec:  120,
	})
	if err != nil {
		t.Fatalf("UpsertHostManifestTarget update: %v", err)
	}
	m, err = LoadHostManifest(path)
	if err != nil {
		t.Fatalf("LoadHostManifest after update: %v", err)
	}
	if len(m.Targets) != 1 {
		t.Fatalf("expected 1 target after update, got %d", len(m.Targets))
	}
	got = m.Targets[0]
	if got.CellName != "alpha-renamed" || got.Harness != "claude-code" || got.WindowSec != 120 {
		t.Fatalf("unexpected updated target: %+v", got)
	}

	// Upsert second target.
	err = UpsertHostManifestTarget(path, HostManifestTarget{
		InstanceID: "ins_beta02",
		CellName:   "beta",
		Harness:    "agy-attach",
	})
	if err != nil {
		t.Fatalf("UpsertHostManifestTarget second: %v", err)
	}
	m, err = LoadHostManifest(path)
	if err != nil {
		t.Fatalf("LoadHostManifest second: %v", err)
	}
	if len(m.Targets) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(m.Targets))
	}
}

func TestHostManifestForwardCompatUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, HostManifestFileName)
	raw := `{"v":1,"future_top_level":true,"targets":[{"instance_id":"ins_fwd01","cell_name":"fwd","future_field":"ok","comes_back_after_restart":true}]}` + "\n"
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := LoadHostManifest(path)
	if err != nil {
		t.Fatalf("LoadHostManifest with unknown fields should succeed (N1 forward-compat): %v", err)
	}
	if len(m.Targets) != 1 || m.Targets[0].InstanceID != "ins_fwd01" || m.Targets[0].CellName != "fwd" {
		t.Fatalf("unexpected manifest: %+v", m)
	}
}

func TestHostManifestRemoveByInstanceID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "orchestrator", HostManifestFileName)

	// Removing from non-existent manifest returns (false, nil) and does not create dir/file.
	removed, err := RemoveHostManifestTargetByInstanceID(path, "ins_missing01")
	if err != nil || removed {
		t.Fatalf("Remove on missing: removed=%v err=%v", removed, err)
	}
	if _, statErr := os.Lstat(filepath.Dir(path)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Remove on missing should not create orchestrator dir: %v", statErr)
	}

	// Insert two targets, remove one.
	if err := UpsertHostManifestTarget(path, HostManifestTarget{InstanceID: "ins_one01", CellName: "one"}); err != nil {
		t.Fatalf("upsert one: %v", err)
	}
	if err := UpsertHostManifestTarget(path, HostManifestTarget{InstanceID: "ins_two02", CellName: "two"}); err != nil {
		t.Fatalf("upsert two: %v", err)
	}

	removed, err = RemoveHostManifestTargetByInstanceID(path, "ins_one01")
	if err != nil || !removed {
		t.Fatalf("Remove ins_one01: removed=%v err=%v", removed, err)
	}
	m, err := LoadHostManifest(path)
	if err != nil {
		t.Fatalf("LoadHostManifest: %v", err)
	}
	if len(m.Targets) != 1 || m.Targets[0].InstanceID != "ins_two02" {
		t.Fatalf("unexpected remaining targets: %+v", m.Targets)
	}

	// Removing again returns (false, nil).
	removed, err = RemoveHostManifestTargetByInstanceID(path, "ins_one01")
	if err != nil || removed {
		t.Fatalf("second Remove ins_one01: removed=%v err=%v", removed, err)
	}
}

func TestHostManifestInvalidInstanceIDRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), HostManifestFileName)
	if err := UpsertHostManifestTarget(path, HostManifestTarget{InstanceID: "../bad"}); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("Upsert bad IID: got %v, want ErrInvalidManifest", err)
	}
	if _, err := RemoveHostManifestTargetByInstanceID(path, "bad"); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("Remove bad IID: got %v, want ErrInvalidManifest", err)
	}
}

func TestHostManifestSymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.json")
	if err := os.WriteFile(realFile, []byte(`{"v":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, HostManifestFileName)
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}

	if err := CheckHostManifestPathSafe(linkPath); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("CheckHostManifestPathSafe(symlink) = %v, want ErrSymlinkRefused", err)
	}
	if err := UpsertHostManifestTarget(linkPath, HostManifestTarget{InstanceID: "ins_sym01", CellName: "sym"}); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("UpsertHostManifestTarget(symlink) = %v, want ErrSymlinkRefused", err)
	}
	if _, err := RemoveHostManifestTargetByInstanceID(linkPath, "ins_sym01"); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("RemoveHostManifestTargetByInstanceID(symlink) = %v, want ErrSymlinkRefused", err)
	}
}

func TestHostManifestConcurrentUpsertAndRemove(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orchestrator", HostManifestFileName)
	var wg sync.WaitGroup
	ids := []string{"ins_conc01", "ins_conc02", "ins_conc03", "ins_conc04", "ins_conc05"}
	for _, id := range ids {
		id := id
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := UpsertHostManifestTarget(path, HostManifestTarget{
				InstanceID: id,
				CellName:   "cell-" + id,
				Harness:    "claude-code",
			}); err != nil {
				t.Errorf("concurrent upsert %s: %v", id, err)
			}
		}()
	}
	wg.Wait()

	m, err := LoadHostManifest(path)
	if err != nil {
		t.Fatalf("LoadHostManifest after concurrent upserts: %v", err)
	}
	if len(m.Targets) != len(ids) {
		t.Fatalf("got %d targets, want %d", len(m.Targets), len(ids))
	}

	for _, id := range ids[:3] {
		id := id
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := RemoveHostManifestTargetByInstanceID(path, id); err != nil {
				t.Errorf("concurrent remove %s: %v", id, err)
			}
		}()
	}
	wg.Wait()

	m, err = LoadHostManifest(path)
	if err != nil {
		t.Fatalf("LoadHostManifest after concurrent removes: %v", err)
	}
	if len(m.Targets) != 2 {
		t.Fatalf("got %d remaining targets, want 2", len(m.Targets))
	}
}
