package proxy

import (
	"runtime"
	"strings"
	"testing"
)

// The CLI hands an attached cell's key to the proxy as --mesh-key-handle on Windows (an inherited HANDLE), as
// Python's launcher does; mesh_conf_from_args takes it there. Without it the Go proxy refused every Windows attach
// ("--mesh needs --mesh-key-fd"), found by the Windows e2e attach of 2026-12-19. Elsewhere the flag isn't a key.
func TestMeshKeyHandleIsTheKeyOnWindows(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the child plays Windows on Linux (an fd is a handle to os.NewFile there)")
	}
	dir := t.TempDir()
	args := []string{"--mesh", "msh_x", "--mesh-registry", "https://reg.example", "--mesh-key-root", dir,
		"--mesh-key-handle", "3"}
	_, win := meshChild(t, dir, args, "windows")
	if strings.Contains(win, MeshNeedsKeyFdText) || strings.Contains(win, "mesh key handle") {
		t.Fatalf("Windows: --mesh-key-handle wasn't taken as the key: %q", win)
	}
	_, lin := meshChild(t, dir, args, "linux")
	if !strings.Contains(lin, MeshNeedsKeyFdText) {
		t.Fatalf("Linux: --mesh-key-handle was taken as the key: %q", lin)
	}
}
