package status

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestResolveInstalledNativeCLI(t *testing.T) {
	t.Run("accepts_valid_manifest_without_sha256", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "native")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, dir)
		exe := filepath.Join(dir, nativeExeName())
		if err := os.WriteFile(exe, []byte("native-cli-payload"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeJSONFile(t, filepath.Join(dir, installManifestFileName), map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exe,
			"files":       []string{exe},
		})
		got, ok := ResolveInstalledNativeCLI(dir)
		if !ok || !sameCleanPath(got, exe) {
			t.Fatalf("ResolveInstalledNativeCLI() = (%q, %v), want (%q, true)", got, ok, exe)
		}
	})

	t.Run("accepts_valid_manifest_with_matching_sha256", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "native")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, dir)
		payload := []byte("verified-native-cli-bytes")
		exe := filepath.Join(dir, nativeExeName())
		if err := os.WriteFile(exe, payload, 0o700); err != nil {
			t.Fatal(err)
		}
		writeJSONFile(t, filepath.Join(dir, installManifestFileName), map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exe,
			"files":       []string{exe},
			"sha256":      sha256Hex(payload),
		})
		got, ok := ResolveInstalledNativeCLI(dir)
		if !ok || !sameCleanPath(got, exe) {
			t.Fatalf("ResolveInstalledNativeCLI() = (%q, %v), want (%q, true)", got, ok, exe)
		}
	})

	t.Run("rejects_unrecorded_sibling_not_in_manifest_files", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "native")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, dir)
		exe := filepath.Join(dir, nativeExeName())
		if err := os.WriteFile(exe, []byte("rogue-sibling"), 0o700); err != nil {
			t.Fatal(err)
		}
		// Manifest exists but does not list a4sx(.exe) in files.
		writeJSONFile(t, filepath.Join(dir, installManifestFileName), map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exe,
			"files":       []string{filepath.Join(dir, "other.exe")},
		})
		if got, ok := ResolveInstalledNativeCLI(dir); ok {
			t.Fatalf("expected rejection for unrecorded sibling, got %q", got)
		}
	})

	t.Run("rejects_tampered_sha256", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "native")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, dir)
		exe := filepath.Join(dir, nativeExeName())
		if err := os.WriteFile(exe, []byte("tampered-bytes"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeJSONFile(t, filepath.Join(dir, installManifestFileName), map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exe,
			"files":       []string{exe},
			"sha256":      sha256Hex([]byte("original-bytes")),
		})
		if got, ok := ResolveInstalledNativeCLI(dir); ok {
			t.Fatalf("expected rejection for tampered sha256, got %q", got)
		}
	})

	t.Run("rejects_symlink_or_reparse_binary", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, "native")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, dir)
		target := filepath.Join(base, "outside-"+nativeExeName())
		if err := os.WriteFile(target, []byte("outside-binary"), 0o700); err != nil {
			t.Fatal(err)
		}
		exe := filepath.Join(dir, nativeExeName())
		writeJSONFile(t, filepath.Join(dir, installManifestFileName), map[string]any{
			"v":           1,
			"install_dir": dir,
			"exe_path":    exe,
			"files":       []string{exe},
		})
		if err := os.Symlink(target, exe); err == nil {
			if got, ok := ResolveInstalledNativeCLI(dir); ok {
				t.Fatalf("expected rejection for symlinked binary, got %q", got)
			}
			return
		}
		// On Windows without SeCreateSymbolicLinkPrivilege, verify the reparse/symlink guard directly.
		if err := os.WriteFile(exe, []byte("reparse-stub"), 0o700); err != nil {
			t.Fatal(err)
		}
		orig := isReparseOrSymlinkFn
		t.Cleanup(func() { isReparseOrSymlinkFn = orig })
		isReparseOrSymlinkFn = func(p string) bool {
			return sameCleanPath(p, exe)
		}
		if got, ok := ResolveInstalledNativeCLI(dir); ok {
			t.Fatalf("expected rejection when binary is a symlink/reparse point, got %q", got)
		}
	})

	t.Run("rejects_mismatched_install_dir", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "native")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		makePrivateTestDir(t, dir)
		exe := filepath.Join(dir, nativeExeName())
		if err := os.WriteFile(exe, []byte("payload"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeJSONFile(t, filepath.Join(dir, installManifestFileName), map[string]any{
			"v":           1,
			"install_dir": filepath.Join(t.TempDir(), "other"),
			"exe_path":    exe,
			"files":       []string{exe},
		})
		if got, ok := ResolveInstalledNativeCLI(dir); ok {
			t.Fatalf("expected rejection for mismatched install_dir, got %q", got)
		}
	})
}

func TestActionRunnerResolveHostStatusCLI(t *testing.T) {
	base := t.TempDir()
	installDir := filepath.Join(base, "native")
	if err := os.MkdirAll(installDir, 0o700); err != nil {
		t.Fatal(err)
	}
	makePrivateTestDir(t, installDir)
	installedBin := filepath.Join(installDir, nativeExeName())
	if err := os.WriteFile(installedBin, []byte("stub"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeJSONFile(t, filepath.Join(installDir, installManifestFileName), map[string]any{
		"v":           1,
		"install_dir": installDir,
		"exe_path":    installedBin,
		"files":       []string{installedBin},
	})

	amdxPy := filepath.Join(base, "amdx.py")
	if err := os.WriteFile(amdxPy, []byte("# stub"), 0o600); err != nil {
		t.Fatal(err)
	}

	// When configured CLI is Python amdx.py, host-status prefers the manifest-verified installed native CLI.
	runner := &ActionRunner{
		CLI:        Amdx{Python: "python3", Script: amdxPy},
		InstallDir: installDir,
	}
	got := runner.resolveHostStatusCLI()
	if !got.IsNative() || !sameCleanPath(got.Bin, installedBin) {
		t.Fatalf("expected manifest-verified native CLI %q, got %+v", installedBin, got)
	}

	// When no verified installed CLI exists, falls back to the configured CLI runner.
	runnerFallback := &ActionRunner{
		CLI:        Amdx{Python: "python3", Script: amdxPy},
		InstallDir: filepath.Join(base, "missing-install"),
	}
	gotFallback := runnerFallback.resolveHostStatusCLI()
	if gotFallback.IsNative() || gotFallback.Script != amdxPy {
		t.Fatalf("expected fallback to configured amdx.py, got %+v", gotFallback)
	}

	// When configured CLI is unset/missing (!CLI.OK()), never escape to InstallDir.
	runnerMissing := &ActionRunner{
		CLI:        Amdx{},
		InstallDir: installDir,
	}
	if gotMissing := runnerMissing.resolveHostStatusCLI(); gotMissing.OK() {
		t.Fatalf("missing CLI runner must not escape to InstallDir, got %+v", gotMissing)
	}
}
