package status

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestAppBundleRootDetection(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "a4sx Mesh.app")
	macOS := filepath.Join(bundle, "Contents", "MacOS")
	exe := filepath.Join(macOS, "a4sx-mesh")

	gotRoot, gotMacOS, ok := AppBundleRoot(exe)
	if !ok || gotRoot != bundle || gotMacOS != macOS {
		t.Fatalf("AppBundleRoot(%q) = (%q, %q, %v), want (%q, %q, true)", exe, gotRoot, gotMacOS, ok, bundle, macOS)
	}

	nonBundles := []string{
		"",
		"a4sx Mesh.app/Contents/MacOS/a4sx-mesh", // relative
		filepath.Join(dir, ".app", "Contents", "MacOS", "a4sx-mesh"),
		filepath.Join(dir, "a4sx Mesh.app", "Contents", "Resources", "a4sx-mesh"),
		filepath.Join(dir, "a4sx Mesh.app", "MacOS", "a4sx-mesh"),
		filepath.Join(dir, "bin", "a4sx-mesh"),
	}
	for _, p := range nonBundles {
		if r, m, ok := AppBundleRoot(p); ok {
			t.Errorf("AppBundleRoot(%q) unexpectedly matched (%q, %q)", p, r, m)
		}
	}
}

func TestBundleSiblingDiscoveryFailClosedAndNonBundlePATHFallback(t *testing.T) {
	dir := t.TempDir()
	makePrivateTestDir(t, dir)
	macOS := filepath.Join(dir, "a4sx Mesh.app", "Contents", "MacOS")
	nonBundleBin := filepath.Join(dir, "standalone-bin")
	pathDir := filepath.Join(dir, "path-bin")
	for _, d := range []string{macOS, nonBundleBin, pathDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	meshExe := filepath.Join(macOS, "a4sx-mesh")
	bundleCLI := filepath.Join(macOS, "a4sx")
	bundleProxy := filepath.Join(macOS, "a4sx-ipc-proxy")
	standaloneExe := filepath.Join(nonBundleBin, "a4sx-mesh")
	pathCLI := filepath.Join(pathDir, "a4sx")
	pathProxy := filepath.Join(pathDir, "a4sx-ipc-proxy")

	for _, p := range []string{meshExe, bundleCLI, bundleProxy, standaloneExe, pathCLI, pathProxy} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	bundleExeFn := func() (string, error) { return meshExe, nil }
	standaloneExeFn := func() (string, error) { return standaloneExe, nil }
	lookPath := func(name string) (string, error) {
		switch name {
		case "a4sx":
			return pathCLI, nil
		case "a4sx-ipc-proxy":
			return pathProxy, nil
		default:
			return "", errors.New("not found")
		}
	}

	// 1. Sibling a4sx and a4sx-ipc-proxy inside Contents/MacOS/ win over PATH.
	gotCLI, ok := findSiblingBinaryWith("a4sx", "darwin", bundleExeFn, lookPath)
	if !ok || gotCLI != bundleCLI {
		t.Fatalf("findSiblingBinaryWith(a4sx) = (%q, %v), want (%q, true)", gotCLI, ok, bundleCLI)
	}
	gotProxy, ok := findSiblingBinaryWith("a4sx-ipc-proxy", "darwin", bundleExeFn, lookPath)
	if !ok || gotProxy != bundleProxy {
		t.Fatalf("findSiblingBinaryWith(a4sx-ipc-proxy) = (%q, %v), want (%q, true)", gotProxy, ok, bundleProxy)
	}

	// 2. findCLIWith also prefers Contents/MacOS/a4sx over PATH.
	t.Setenv("A4SX_CLI_BIN", "")
	cli := findCLIWith("", filepath.Join(dir, "empty-state"), "darwin", bundleExeFn, lookPath)
	if cli.Bin != bundleCLI {
		t.Fatalf("findCLIWith = %+v, want Bin=%q", cli, bundleCLI)
	}

	// 3. F1: Inside a .app bundle, missing sibling MUST fail closed (never fall back to PATH).
	if err := os.Remove(bundleProxy); err != nil {
		t.Fatal(err)
	}
	if gotProxy, ok := findSiblingBinaryWith("a4sx-ipc-proxy", "darwin", bundleExeFn, lookPath); ok {
		t.Fatalf("inside .app bundle, missing sibling must fail closed, got %q", gotProxy)
	}

	// 4. F1: Inside a .app bundle, directory pretending to be sibling MUST fail closed.
	if err := os.Mkdir(bundleProxy, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBundleExecutable(bundleProxy, "darwin"); !errors.Is(err, ErrBundleInvalidExecutable) {
		t.Fatalf("expected ErrBundleInvalidExecutable for directory, got %v", err)
	}
	if gotProxy, ok := findSiblingBinaryWith("a4sx-ipc-proxy", "darwin", bundleExeFn, lookPath); ok {
		t.Fatalf("inside .app bundle, invalid sibling dir must fail closed, got %q", gotProxy)
	}

	// 5. F1: Inside a .app bundle, non-executable sibling on Unix MUST fail closed.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(bundleCLI, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateBundleExecutable(bundleCLI, "darwin"); !errors.Is(err, ErrBundleInvalidExecutable) {
			t.Fatalf("expected ErrBundleInvalidExecutable for non-executable file, got %v", err)
		}
		if gotCLI, ok := findSiblingBinaryWith("a4sx", "darwin", bundleExeFn, lookPath); ok {
			t.Fatalf("inside .app bundle, non-executable sibling must fail closed, got %q", gotCLI)
		}
		if cli := findCLIWith("", filepath.Join(dir, "empty-state"), "darwin", bundleExeFn, lookPath); cli.Bin != "" || cli.OK() {
			t.Fatalf("findCLIWith inside .app bundle must fail closed on non-executable sibling, got %+v", cli)
		}
	}

	// 6. Outside a .app bundle, PATH fallback continues to work cleanly.
	gotCLI, ok = findSiblingBinaryWith("a4sx", "darwin", standaloneExeFn, lookPath)
	if !ok || gotCLI != pathCLI {
		t.Fatalf("outside .app bundle, expected PATH fallback %q, got (%q, %v)", pathCLI, gotCLI, ok)
	}
	cli = findCLIWith("", filepath.Join(dir, "empty-state"), "darwin", standaloneExeFn, lookPath)
	if cli.Bin != pathCLI {
		t.Fatalf("outside .app bundle, findCLIWith expected PATH fallback %q, got %+v", pathCLI, cli)
	}
}

func TestBundleSiblingRefusesSymlinkEscapeAndFailsClosedDespitePATHAndAmdx(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "a4sx Mesh.app")
	macOS := filepath.Join(bundle, "Contents", "MacOS")
	helpers := filepath.Join(bundle, "Contents", "Helpers")
	outsideDir := filepath.Join(dir, "outside")
	pathDir := filepath.Join(dir, "path-bin")
	stateDir := filepath.Join(dir, "state")
	for _, d := range []string{macOS, helpers, outsideDir, pathDir, stateDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	meshExe := filepath.Join(macOS, "a4sx-mesh")
	outsideBin := filepath.Join(outsideDir, "evil-a4sx")
	internalBin := filepath.Join(helpers, "a4sx-ipc-proxy-real")
	pathCLI := filepath.Join(pathDir, "a4sx")
	amdxPy := filepath.Join(stateDir, "amdx.py")
	for _, p := range []string{meshExe, outsideBin, internalBin, pathCLI, amdxPy} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeJSONFile(t, filepath.Join(stateDir, "claude-code-plugin", "a4sx-mesh", ".mcp.json"), map[string]any{
		"mcpServers": map[string]any{
			"a4sx_mesh": map[string]any{
				"command": "python3",
				"args":    []string{amdxPy, "mcp"},
			},
		},
	})

	escapeLink := filepath.Join(macOS, "a4sx")
	if err := os.Symlink(outsideBin, escapeLink); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on this Windows host: %v", err)
		}
		t.Fatalf("os.Symlink escape: %v", err)
	}
	internalLink := filepath.Join(macOS, "a4sx-ipc-proxy")
	if err := os.Symlink(internalBin, internalLink); err != nil {
		t.Fatalf("os.Symlink internal: %v", err)
	}

	// Escaping symlink MUST be refused with ErrBundleSymlinkEscape.
	if _, err := ValidateBundleExecutable(escapeLink, "darwin"); !errors.Is(err, ErrBundleSymlinkEscape) {
		t.Fatalf("expected ErrBundleSymlinkEscape for %q -> %q, got %v", escapeLink, outsideBin, err)
	}
	if got, ok := resolveBundleSibling(meshExe, "a4sx", "darwin"); ok {
		t.Fatalf("resolveBundleSibling must refuse escaping symlink, got %q", got)
	}

	// F1 regression: symlinked-out Contents/MacOS/a4sx MUST return not-found even when
	// a valid a4sx is on PATH and amdx.py is configured.
	exeFn := func() (string, error) { return meshExe, nil }
	lookPath := func(name string) (string, error) {
		if name == "a4sx" {
			return pathCLI, nil
		}
		return "", errors.New("not found")
	}
	if gotCLI, ok := findSiblingBinaryWith("a4sx", "darwin", exeFn, lookPath); ok {
		t.Fatalf("findSiblingBinaryWith must fail closed on escaping symlink even with PATH available, got %q", gotCLI)
	}
	t.Setenv("A4SX_CLI_BIN", "")
	if cli := findCLIWith("", stateDir, "darwin", exeFn, lookPath); cli.OK() || cli.Bin != "" || cli.Script != "" {
		t.Fatalf("findCLIWith must fail closed on escaping symlink (no PATH or amdx.py fallback), got %+v", cli)
	}

	// Internal symlink staying inside a4sx Mesh.app is allowed.
	gotProxy, ok := resolveBundleSibling(meshExe, "a4sx-ipc-proxy", "darwin")
	if !ok || gotProxy != internalLink {
		t.Fatalf("expected internal bundle symlink %q to be allowed, got (%q, %v)", internalLink, gotProxy, ok)
	}
}

func TestValidateBundleExecutableRejectsWritableModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits (0o022) are enforced on Unix hosts")
	}
	dir := t.TempDir()
	macOS := filepath.Join(dir, "a4sx Mesh.app", "Contents", "MacOS")
	if err := os.MkdirAll(macOS, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(macOS, "a4sx")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 0755 owned by current user succeeds.
	if got, err := ValidateBundleExecutable(bin, "darwin"); err != nil || got != bin {
		t.Fatalf("ValidateBundleExecutable(0755) = (%q, %v), want (%q, nil)", got, err, bin)
	}

	// 0777 (world-writable) and 0775 (group-writable) MUST be rejected with ErrBundleUnsafePermissions.
	for _, mode := range []os.FileMode{0o777, 0o775, 0o757} {
		if err := os.Chmod(bin, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateBundleExecutable(bin, "darwin"); !errors.Is(err, ErrBundleUnsafePermissions) {
			t.Fatalf("ValidateBundleExecutable(%04o) = %v, want ErrBundleUnsafePermissions", mode, err)
		}
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	// Group- or world-writable Contents/MacOS parent directory MUST also be rejected.
	for _, dirMode := range []os.FileMode{0o777, 0o775} {
		if err := os.Chmod(macOS, dirMode); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateBundleExecutable(bin, "darwin"); !errors.Is(err, ErrBundleUnsafePermissions) {
			t.Fatalf("ValidateBundleExecutable(dir %04o) = %v, want ErrBundleUnsafePermissions", dirMode, err)
		}
	}
	_ = os.Chmod(macOS, 0o755)
}
