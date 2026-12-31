package orchestrator

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWave51LoadHostConfigRefusesSymlinkAndNonRegular(t *testing.T) {
	dir := t.TempDir()
	realCfg := filepath.Join(dir, "real-host-manifest.json")
	if err := os.WriteFile(realCfg, []byte(`{"v":1,"targets":[]}`), 0o600); err != nil {
		t.Fatalf("write realCfg: %v", err)
	}

	// Non-regular (directory) must be refused with ErrSymlinkRefused.
	subDir := filepath.Join(dir, "cfg-dir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if _, err := LoadHostConfig(subDir, true); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused for directory, got %v", err)
	}

	// Symlink (when OS allows creating one without elevation) must be refused.
	linkCfg := filepath.Join(dir, "link-host-manifest.json")
	if err := os.Symlink(realCfg, linkCfg); err == nil {
		if _, err := LoadHostConfig(linkCfg, true); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for symlink, got %v", err)
		}
	}
}

func TestWave51WriteHostPIDRecordRefusesSymlinkAndNonRegular(t *testing.T) {
	dir := t.TempDir()
	subDir := filepath.Join(dir, "pid-dir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := WriteHostPIDRecord(subDir, 1234, "start-token"); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused for directory, got %v", err)
	}

	target := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	linkPID := filepath.Join(dir, "orchestrator.pid")
	if err := os.Symlink(target, linkPID); err == nil {
		if err := WriteHostPIDRecord(linkPID, 1234, "start-token"); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("expected ErrSymlinkRefused for symlink, got %v", err)
		}
		got, _ := os.ReadFile(target)
		if string(got) != "keep" {
			t.Fatalf("symlink target was modified: %q", string(got))
		}
	}
}
