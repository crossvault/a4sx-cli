package proxy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// The mesh self-test: it runs in its own process (here a child, as mesh-capabilities is),
// uses only a dummy key, and leaves no file, fd or handle behind.
const selfTestEnv = "A4SX_GO_TEST_SELFTEST"

// selfTestRuns between the counts (#3371 review N1): on Windows the runtime's own handles move a little under
// load, so it fails there only on growth per call (a leak adds a handle per run); elsewhere the count is exact.
const selfTestRuns = 20

func selfTestGrew(before, after int) bool {
	if runtime.GOOS == "windows" {
		return after-before >= selfTestRuns
	}
	return after != before
}

func TestSelfTestHelper(t *testing.T) {
	mode := os.Getenv(selfTestEnv)
	if mode == "" {
		t.Skip("child process of the self-test tests only")
	}
	if mode == "harden-fails" {
		selfTestHarden = func() bool { return false }
	}
	// agy's #3371 nit (a 1-in-11 flake under parallel load): one OS thread, a GC and a pause before each count, and
	// twenty runs between them. A first run loads what the OS loads once (security DLLs, the user's token); after it a
	// leak grows by a handle per run (10), while the runtime's own noise stays within a couple.
	runtime.GOMAXPROCS(1)
	settle := func() int {
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
		return openHandles()
	}
	caps := MeshCapabilitiesChecked()
	before := settle()
	for i := 0; i < selfTestRuns; i++ {
		caps = MeshCapabilitiesChecked()
	}
	after := settle()
	m := map[string]any{}
	for _, kv := range caps {
		m[kv.K] = kv.V
	}
	b, _ := json.Marshal(map[string]any{"caps": m, "before": before, "after": after})
	os.Stdout.Write(append(b, '\n'))
	os.Exit(0)
}

type selfTestOut struct {
	Caps          map[string]any `json:"caps"`
	Before, After int
}

func runSelfTest(t *testing.T, mode, tmp, home string) selfTestOut {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSelfTestHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), selfTestEnv+"="+mode, "TMPDIR="+tmp, "TMP="+tmp, "TEMP="+tmp, "HOME="+home,
		"USERPROFILE="+home, "XDG_STATE_HOME="+filepath.Join(home, "state"), "LOCALAPPDATA="+filepath.Join(home, "state"))
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("self-test child: %v %s", err, out)
	}
	var r selfTestOut
	for _, line := range splitLines(out) {
		if len(line) > 0 && line[0] == '{' {
			if err := json.Unmarshal(line, &r); err == nil {
				return r
			}
		}
	}
	t.Fatalf("no answer: %s", out)
	return r
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			out = append(out, b[start:i])
			start = i + 1
		}
	}
	return append(out, b[start:])
}

// Mesh mode runs here: "mesh" is reported; nothing is left behind (no temp folder, the same number of open fds or
// handles); no real key is read: the key folders are absent, or (POSIX) there but unreadable, and it still passes.
func TestMeshSelfTestPassesAndLeavesNothing(t *testing.T) {
	for _, keys := range []string{"absent", "unreadable"} {
		t.Run(keys, func(t *testing.T) {
			if keys == "unreadable" && runtime.GOOS == "windows" {
				t.Skip("no mode bits to take away on Windows")
			}
			tmp, home := t.TempDir(), t.TempDir()
			if keys == "unreadable" {
				kd := filepath.Join(home, "state", "a4sx", "keys", "cells", "msh_x")
				_ = os.MkdirAll(kd, 0o700)
				_ = os.WriteFile(filepath.Join(kd, "bob.key"), []byte("ge_read_real_key_never_read\n"), 0o600)
				_ = os.Chmod(filepath.Join(kd, "bob.key"), 0)
				_ = os.Chmod(kd, 0)
				t.Cleanup(func() { _ = os.Chmod(kd, 0o700) })
			}
			r := runSelfTest(t, "pass", tmp, home)
			if _, ok := r.Caps["mesh"]; !ok {
				t.Fatalf("no mesh: %v", r.Caps)
			}
			if r.Before <= 0 || selfTestGrew(r.Before, r.After) {
				t.Fatalf("open fds/handles %d before, %d after %d runs", r.Before, r.After, selfTestRuns)
			}
			if left, _ := os.ReadDir(tmp); len(left) != 0 {
				t.Fatalf("left behind in the temp folder: %v", left)
			}
		})
	}
}

// The hardening fails: "mesh" is left out and mesh_unavailable says why; every other capability stays.
func TestMeshSelfTestHardeningFailureDropsMesh(t *testing.T) {
	r := runSelfTest(t, "harden-fails", t.TempDir(), t.TempDir())
	if _, ok := r.Caps["mesh"]; ok {
		t.Fatalf("mesh reported although the hardening failed: %v", r.Caps)
	}
	if r.Caps["mesh_unavailable"] != "hardening" || r.Caps["claude_attach"] != true || r.Caps["impl"] != "go" {
		t.Fatalf("caps %v", r.Caps)
	}
}

// The key intake can't work (no temp folder to stage the dummy key in): "mesh" is left out, "key_intake".
func TestMeshSelfTestKeyIntakeFailureDropsMesh(t *testing.T) {
	r := runSelfTest(t, "pass", filepath.Join(t.TempDir(), "absent"), t.TempDir())
	if _, ok := r.Caps["mesh"]; ok || r.Caps["mesh_unavailable"] != "key_intake" {
		t.Fatalf("caps %v", r.Caps)
	}
}
